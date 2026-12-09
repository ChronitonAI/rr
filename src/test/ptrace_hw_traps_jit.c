/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"
#include "ptrace_util.h"

/* A ptracer arms write watchpoints in all of its tracee's watchpoint slots
   (up to four), and the tracee writes one. Replay can program debug
   registers to advance to that trap, and the kernel keeps them reserved for
   ptrace afterwards. Then the tracee gets a SIGBUS in JIT code, as in
   async_signal_jit, which replay must find with a hardware breakpoint on
   the JIT instruction. */

typedef void (*jit_fn)(void*);

#if defined(__i386__)
static const char code[] = {
  0x8b, 0x44, 0x24, 0x04, // MOV EAX,[ESP+4]
  0x8a, 0x00,             // MOV AL,[EAX]
  0xc3                    // RET
};
#elif defined(__x86_64__)
static const char code[] = {
  0x8a, 0x07, // MOV AL,[RDI]
  0xc3        // RET
};
#else
static const char code[] = {
  0x0,  0x0,  0x40, 0xF9, // LDR X0,[X0]
  0xC0, 0x03, 0x5F, 0xD6  // RET
};
#endif

static void* code_page;
static sigjmp_buf after_sigbus;
static volatile uint32_t watched[4];

static void on_bus(int sig, __attribute__((unused)) siginfo_t* si,
                   __attribute__((unused)) void* ctx) {
  if (sig == SIGBUS && memcmp(code, code_page, sizeof(code)) == 0) {
    siglongjmp(after_sigbus, 1);
  }
  _exit(1);
}

static void child_main(int ready_fd) {
  char ch;
  int fd;
  uint8_t* sigbus_page;
  struct sigaction sa;

  code_page = mmap(NULL, sizeof(code), PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(code_page != MAP_FAILED);
  fd = open("ptrace_hw_traps_jit_file", O_RDWR | O_CREAT | O_EXCL, 0700);
  test_assert(fd >= 0);
  test_assert(0 == unlink("ptrace_hw_traps_jit_file"));
  sigbus_page = mmap(NULL, 8, PROT_READ, MAP_PRIVATE, fd, 0);
  test_assert(sigbus_page != MAP_FAILED);
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = on_bus;
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);
  test_assert(0 == sigaction(SIGBUS, &sa, NULL));

  test_assert(1 == read(ready_fd, &ch, 1));
  watched[1] = 1;

  memcpy(code_page, code, sizeof(code));
  __builtin___clear_cache((char*)code_page, (char*)code_page + sizeof(code));
  if (!sigsetjmp(after_sigbus, 1)) {
    ((jit_fn)code_page)(sigbus_page);
    _exit(2);
  }
  _exit(77);
}

int main(void) {
  pid_t child;
  int status;
  int pipe_fds[2];
  int i;
  siginfo_t si;

  test_assert(0 == pipe(pipe_fds));
  child = fork();
  test_assert(child >= 0);
  if (!child) {
    child_main(pipe_fds[0]);
  }
  test_assert(child > 1);

  test_assert(0 == ptrace(PTRACE_ATTACH, child, NULL, NULL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == ((SIGSTOP << 8) | 0x7f));
  if (ptrace_hw_slots(child, HW_WRITE) < 2) {
    atomic_puts("Not enough hardware watchpoint slots, skipping test");
    test_assert(0 == kill(child, SIGKILL));
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  test_assert(1 == write(pipe_fds[1], "x", 1));

  for (i = 0; i < 4 && i < ptrace_hw_slots(child, HW_WRITE); ++i) {
    ptrace_set_hw_slot(child, i, HW_WRITE, (uintptr_t)&watched[i], 4);
  }
  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == ((SIGTRAP << 8) | 0x7f));
  test_assert(0 == ptrace(PTRACE_GETSIGINFO, child, NULL, &si));
  test_assert(ptrace_hw_trap_slots(child, &si) == 0x2);
  ptrace_clear_hw_slots(child);

  /* The SIGBUS */
  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == ((SIGBUS << 8) | 0x7f));
  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, (void*)SIGBUS));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 77);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
