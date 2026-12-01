/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* Events that happen while EFLAGS.AC is set, after which replay calls into a
   remix module with the registers of the stopped task:
   -- signals raised by our own instructions (rr resets the flags after
   syscalls, but not here), with code that ran in writable memory, so that
   remix has write-protected pages that rr asks the module about when it
   checks its memory map (--check-cached-mmaps);
   -- a context switch out of a loop that runs with AC set, to a child that
   maps the memory the loop's code is in a second time, so that when we
   resume, remix learns that the code is aliased and drops its translation.
   Linux sets CR0.AM, so with AC set a misaligned memory access in user mode
   raises SIGBUS. While AC is set we only make aligned accesses and no
   syscalls. */

#define AC_FLAG 0x40000

#if defined(__x86_64__)
#define SP "rsp"
#else
#define SP "esp"
#endif

static void set_ac(void) {
  __asm__ __volatile__("pushf\n\t"
                       "orl %0,(%%" SP ")\n\t"
                       "popf\n\t"
                       :
                       : "i"(AC_FLAG)
                       : "cc", "memory");
}

static void clear_ac(void) {
  __asm__ __volatile__("pushf\n\t"
                       "andl %0,(%%" SP ")\n\t"
                       "popf\n\t"
                       :
                       : "i"(~AC_FLAG)
                       : "cc", "memory");
}

static int ac_is_set(void) {
  uintptr_t flags;
  __asm__ __volatile__("pushf\n\t"
                       "pop %0\n\t"
                       : "=r"(flags)
                       :
                       : "memory");
  return (flags & AC_FLAG) != 0;
}

static volatile int handler_ac_set;

static void handler(__attribute__((unused)) int sig,
                    __attribute__((unused)) siginfo_t* si, void* user) {
  ucontext_t* ctx = (ucontext_t*)user;
  handler_ac_set = ac_is_set();
  /* Skip the ud2 */
#if defined(__x86_64__)
  ctx->uc_mcontext.gregs[REG_RIP] += 2;
#else
  ctx->uc_mcontext.gregs[REG_EIP] += 2;
#endif
}

/* Write "mov $value,%eax; ret" */
static void write_function(uint8_t* p, uint32_t value) {
  p[0] = 0xb8;
  memcpy(p + 1, &value, 4);
  p[5] = 0xc3;
}

static const uint8_t spin_code[] = {
#if defined(__x86_64__)
  0xc7, 0x07, 0x01, 0x00, 0x00, 0x00, /* movl $1,(%rdi) */
  0x83, 0x3e, 0x00,                   /* 1: cmpl $0,(%rsi) */
  0x74, 0xfb,                         /* je 1b */
  0xc3                                /* ret */
#else
  0x8b, 0x4c, 0x24, 0x04,             /* mov 4(%esp),%ecx */
  0x8b, 0x54, 0x24, 0x08,             /* mov 8(%esp),%edx */
  0xc7, 0x01, 0x01, 0x00, 0x00, 0x00, /* movl $1,(%ecx) */
  0x83, 0x3a, 0x00,                   /* 1: cmpl $0,(%edx) */
  0x74, 0xfb,                         /* je 1b */
  0xc3                                /* ret */
#endif
};

/* Sets *ready and waits for *done */
typedef void (*SpinFunc)(volatile int* ready, volatile int* done);

int main(void) {
  size_t page_size = sysconf(_SC_PAGESIZE);
  struct sigaction sa;
  uint8_t* code;
  volatile int* flags;
  int memfd;
  int pipe_fds[2];
  pid_t child;
  int status;
  int i;

  sa.sa_sigaction = handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO;
  test_assert(0 == sigaction(SIGILL, &sa, NULL));

  /* Signals with AC set, after code ran in writable memory */
  code = (uint8_t*)mmap(NULL, page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(code != MAP_FAILED);
  write_function(code, 1);
  for (i = 0; i < 3; ++i) {
    int ret;
    set_ac();
    ret = ((int (*)(void))code)();
    __asm__ __volatile__("ud2" ::: "memory");
    test_assert(ac_is_set());
    clear_ac();
    test_assert(ret == 1);
    test_assert(handler_ac_set);
  }

  /* A context switch out of a loop with AC set */
  memfd = syscall(RR_memfd_create, "alignment_check_flag", 0);
  test_assert(memfd >= 0);
  test_assert(0 == ftruncate(memfd, page_size));
  flags = (volatile int*)mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  test_assert(flags != MAP_FAILED);
  test_assert(0 == pipe(pipe_fds));
  child = fork();
  if (!child) {
    void* p;
    char ch;
    while (!flags[0]) {
    }
    p = mmap(NULL, page_size, PROT_READ, MAP_SHARED, memfd, 0);
    test_assert(p != MAP_FAILED);
    flags[1] = 1;
    /* Keep the mapping until the parent has resumed. */
    test_assert(1 == read(pipe_fds[0], &ch, 1));
    return 0;
  }
  /* Map the code only now, so that the child doesn't inherit the mapping. */
  code = (uint8_t*)mmap(NULL, page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_SHARED, memfd, 0);
  test_assert(code != MAP_FAILED);
  memcpy(code, spin_code, sizeof(spin_code));
  set_ac();
  ((SpinFunc)code)(&flags[0], &flags[1]);
  test_assert(ac_is_set());
  clear_ac();
  test_assert(1 == write(pipe_fds[1], "x", 1));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
