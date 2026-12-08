/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"
#include "../ptrace_util.h"

/* A ptracer arms an execute breakpoint and a write watchpoint in its tracee's
   debug registers. ptrace_hw_traps_gdb.py debugs the tracee's replay with gdb
   breakpoints and watchpoints, a checkpoint and reverse execution while they
   are armed. */

#define ITERATIONS 3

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

  ptrace_poke_x86_debug_reg(child, 0, (uintptr_t)exec_target);
  ptrace_poke_x86_debug_reg(child, 1, (uintptr_t)&ptracer_watched);
  addresses_poked();
  ptrace_poke_x86_debug_reg(child, 7,
                            DR7_SLOT(0, DR7_TYPE_EXEC, DR7_LEN_1) |
                                DR7_SLOT(1, DR7_TYPE_WRITE, DR7_LEN_4));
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
    dr6 = ptrace_peek_x86_debug_reg(child, 6) & 0xf;
    if (dr6 == 0x1) {
      ++exec_traps;
    } else {
      test_assert(dr6 == 0x2);
      ++write_traps;
    }
    ptrace_poke_x86_debug_reg(child, 6, 0);
    test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
  }
  test_assert(exec_traps == ITERATIONS);
  test_assert(write_traps == ITERATIONS);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
