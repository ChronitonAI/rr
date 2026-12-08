/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* A ptracer arms an execute breakpoint and a write watchpoint in its tracee's
   debug registers. ptrace_hw_traps_gdb.py debugs the tracee's replay with gdb
   breakpoints and watchpoints, a checkpoint and reverse execution while they
   are armed. */

#ifndef TRAP_HWBKPT
#define TRAP_HWBKPT 4
#endif

#define ITERATIONS 3

/* DR7: local enable of DRi, its type and its length */
#define DR7_ENABLE(i) (1UL << (2 * (i)))
#define DR7_TYPE(i, type) ((unsigned long)(type) << (16 + 4 * (i)))
#define DR7_LEN(i, len) ((unsigned long)(len) << (18 + 4 * (i)))
#define TYPE_EXEC 0
#define TYPE_WRITE 1
#define LEN_1 0
#define LEN_4 3

static volatile int ptracer_watched;
static volatile int gdb_watched;

static void __attribute__((noinline)) exec_target(void) {
  __asm__ __volatile__("" ::: "memory");
}

static void __attribute__((noinline)) traps_armed(void) {
  __asm__ __volatile__("" ::: "memory");
}

static void __attribute__((noinline)) between_traps(void) {
  __asm__ __volatile__("" ::: "memory");
}

static void __attribute__((noinline)) traps_done(void) {
  __asm__ __volatile__("" ::: "memory");
}

static void __attribute__((noinline)) addresses_poked(void) {
  __asm__ __volatile__("" ::: "memory");
}

static pid_t child;

static void poke_dr(int i, uintptr_t value) {
  test_assert(0 ==
              ptrace(PTRACE_POKEUSER, child,
                     (void*)(offsetof(struct user, u_debugreg) +
                             i * sizeof(((struct user*)0)->u_debugreg[0])),
                     (void*)value));
}

static uintptr_t peek_dr6(void) {
  long value;
  errno = 0;
  value = ptrace(PTRACE_PEEKUSER, child,
                 (void*)(offsetof(struct user, u_debugreg) +
                         6 * sizeof(((struct user*)0)->u_debugreg[0])),
                 NULL);
  test_assert(errno == 0);
  return value;
}

int main(void) {
  int status;
  int pipe_fds[2];
  int exec_traps = 0;
  int write_traps = 0;

  test_assert(0 == pipe(pipe_fds));

  if (0 == (child = fork())) {
    char ch;
    int i;
    test_assert(1 == read(pipe_fds[0], &ch, 1));
    traps_armed();
    for (i = 0; i < ITERATIONS; ++i) {
      exec_target();
      between_traps();
      ptracer_watched = i;
      gdb_watched = i + 1;
    }
    traps_done();
    return 77;
  }
  test_assert(child > 1);
  atomic_printf("child %d\n", child);

  test_assert(0 == ptrace(PTRACE_ATTACH, child, NULL, NULL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == ((SIGSTOP << 8) | 0x7f));

  poke_dr(0, (uintptr_t)exec_target);
  poke_dr(1, (uintptr_t)&ptracer_watched);
  addresses_poked();
  poke_dr(7, DR7_ENABLE(0) | DR7_TYPE(0, TYPE_EXEC) | DR7_LEN(0, LEN_1) |
                 DR7_ENABLE(1) | DR7_TYPE(1, TYPE_WRITE) | DR7_LEN(1, LEN_4));
  test_assert(1 == write(pipe_fds[1], "x", 1));
  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));

  while (1) {
    siginfo_t si;
    uintptr_t dr6;

    test_assert(child == waitpid(child, &status, 0));
    if (WIFEXITED(status)) {
      test_assert(WEXITSTATUS(status) == 77);
      break;
    }
    test_assert(status == ((SIGTRAP << 8) | 0x7f));
    test_assert(0 == ptrace(PTRACE_GETSIGINFO, child, NULL, &si));
    test_assert(si.si_code == TRAP_HWBKPT);
    dr6 = peek_dr6() & 0xf;
    if (dr6 == 0x1) {
      ++exec_traps;
    } else {
      test_assert(dr6 == 0x2);
      ++write_traps;
    }
    poke_dr(6, 0);
    test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
  }
  test_assert(exec_traps == ITERATIONS);
  test_assert(write_traps == ITERATIONS);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
