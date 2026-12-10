/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

typedef void (*jit_fn)(void*);

#if defined(__i386__)
static const char code[] = {
  0x8b, 0x44, 0x24, 0x04,   // MOV EAX,[ESP+4]
  0x8a, 0x00,               // MOV AL,[EAX]
  0xc3                      // RET
};
#elif defined(__x86_64__)
static const char code[] = {
  0x8a, 0x07,   // MOV AL,[RDI]
  0xc3          // RET
};
#else
static const char code[] = {
  0x0, 0x0, 0x40, 0xF9,   // LDR X0,[X0]
  0xC0, 0x03, 0x5F, 0xD6  // RET
};
#endif

static void* code_page;
static uint8_t* sigbus_page;
static pthread_barrier_t barrier;
static __thread sigjmp_buf after_sigbus;
/* The debugger watches these. */
char watched[32];

static void on_bus(int sig, __attribute__((unused)) siginfo_t* si,
    __attribute__((unused)) void* ctx) {
  if (sig == SIGBUS && memcmp(code, code_page, sizeof(code)) == 0) {
    siglongjmp(after_sigbus, 1);
  } else {
    const char msg[] = "replay saw invalid instruction\n";
    write(STDERR_FILENO, msg, sizeof(msg) - 1);
    _exit(1);
  }
}

/* Makes a system call that the syscall buffer doesn't handle, at
 * yield_insn, then runs the JIT code. */
static void __attribute__((noinline)) yield_then_jit(void) {
  if (sigsetjmp(after_sigbus, 1)) {
    return;
  }
#if defined(__x86_64__)
  long ret;
  __asm__ __volatile__(".globl yield_insn\n\t"
                       "yield_insn:\n\t"
                       "syscall\n\t"
                       "nop\n\t"
                       : "=a"(ret)
                       : "a"(SYS_sched_yield)
                       : "rcx", "r11", "memory");
#elif defined(__i386__)
  long ret;
  __asm__ __volatile__(".globl yield_insn\n\t"
                       "yield_insn:\n\t"
                       "int $0x80\n\t"
                       "nop\n\t"
                       : "=a"(ret)
                       : "a"(SYS_sched_yield)
                       : "memory");
#else
  sched_yield();
#endif
  ((jit_fn)code_page)(sigbus_page);
  atomic_puts("Should have taken a SIGBUS, but didn't");
  _exit(1);
}

static void* do_thread(__attribute__((unused)) void* p) {
  pthread_barrier_wait(&barrier);
  yield_then_jit();
  pthread_barrier_wait(&barrier);
  return NULL;
}

int main(void) {
  code_page = mmap(NULL, sizeof(code), PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(code_page != MAP_FAILED);

  int fd = open("tmp", O_RDWR | O_CREAT, 0700);
  test_assert(fd >= 0);
  unlink("tmp");
  sigbus_page = mmap(NULL, 8, PROT_READ, MAP_PRIVATE, fd, 0);
  test_assert(sigbus_page != MAP_FAILED);

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = on_bus;
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);
  test_assert(sigaction(SIGBUS, &sa, NULL) == 0);

  memcpy(code_page, code, sizeof(code));
  __builtin___clear_cache((char*)code_page, (char*)(code_page + sizeof(code)));

  pthread_barrier_init(&barrier, NULL, 2);
  pthread_t thread;
  test_assert(pthread_create(&thread, NULL, do_thread, NULL) == 0);
  /* This thread runs the JIT code first, then the other thread. */
  yield_then_jit();
  for (int i = 0; i < 4; ++i) {
    watched[8 * i] = 1;
  }
  pthread_barrier_wait(&barrier);
  pthread_barrier_wait(&barrier);
  test_assert(pthread_join(thread, NULL) == 0);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
