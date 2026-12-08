/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"
#include "../ptrace_util.h"

/* A ptracer sets write watchpoints in its tracee's debug registers: in DR0,
   DR1 and DR2, then in DR3 alone, then in all four. The tracee stores to a
   watched byte once in each configuration. Then it gets a SIGBUS in JIT code,
   as in async_signal_jit. Replay finds that signal with a hardware breakpoint
   on the JIT instruction, so it must leave a debug register free for it. */

typedef void (*jit_fn)(void*);

#if defined(__i386__)
static const char code[] = {
  0x8b, 0x44, 0x24, 0x04, // MOV EAX,[ESP+4]
  0x8a, 0x00,             // MOV AL,[EAX]
  0xc3                    // RET
};
#else
static const char code[] = {
  0x8a, 0x07, // MOV AL,[RDI]
  0xc3        // RET
};
#endif

static volatile unsigned char watched[4];
static void* code_page;

static void on_bus(int sig, __attribute__((unused)) siginfo_t* si,
                   __attribute__((unused)) void* ctx) {
  if (sig == SIGBUS && memcmp(code, code_page, sizeof(code)) == 0) {
    _exit(77);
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
  watched[0] = 1;
  watched[3] = 1;
  watched[2] = 1;

  /* Patch the JIT page after those syscalls, then execute it. */
  memcpy(code_page, code, sizeof(code));
  __builtin___clear_cache((char*)code_page, (char*)code_page + sizeof(code));
  ((jit_fn)code_page)(sigbus_page);
  _exit(2);
}

static void continue_to_trap(pid_t child, uintptr_t dr6) {
  int status;
  siginfo_t si;
  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == ((SIGTRAP << 8) | 0x7f));
  test_assert(0 == ptrace(PTRACE_GETSIGINFO, child, NULL, &si));
  test_assert(si.si_code == TRAP_HWBKPT);
  test_assert((ptrace_peek_x86_debug_reg(child, 6) & 0xf) == dr6);
  ptrace_poke_x86_debug_reg(child, 6, 0);
  ptrace_poke_x86_debug_reg(child, 7, 0);
}

int main(void) {
  pid_t child;
  int status;
  int pipe_fds[2];
  int i;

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
  test_assert(1 == write(pipe_fds[1], "x", 1));

  for (i = 0; i < 3; ++i) {
    ptrace_poke_x86_debug_reg(child, i, (uintptr_t)&watched[i]);
  }
  ptrace_poke_x86_debug_reg(child, 7,
                            DR7_SLOT(0, DR7_TYPE_WRITE, DR7_LEN_1) |
                                DR7_SLOT(1, DR7_TYPE_WRITE, DR7_LEN_1) |
                                DR7_SLOT(2, DR7_TYPE_WRITE, DR7_LEN_1));
  continue_to_trap(child, 0x1);

  ptrace_poke_x86_debug_reg(child, 3, (uintptr_t)&watched[3]);
  ptrace_poke_x86_debug_reg(child, 7, DR7_SLOT(3, DR7_TYPE_WRITE, DR7_LEN_1));
  continue_to_trap(child, 0x8);

  ptrace_poke_x86_debug_reg(child, 7,
                            DR7_SLOT(0, DR7_TYPE_WRITE, DR7_LEN_1) |
                                DR7_SLOT(1, DR7_TYPE_WRITE, DR7_LEN_1) |
                                DR7_SLOT(2, DR7_TYPE_WRITE, DR7_LEN_1) |
                                DR7_SLOT(3, DR7_TYPE_WRITE, DR7_LEN_1));
  continue_to_trap(child, 0x4);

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
