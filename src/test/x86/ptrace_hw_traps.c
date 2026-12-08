/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"
#include "../ptrace_util.h"

/* A ptracer arms hardware breakpoints and watchpoints in its tracee's debug
   registers. rr records their SIGTRAPs as deterministic signals, which replay
   must find again at the same points. The ptracer gets the kernel's result of
   each debug register write. The tracee runs one phase of code per
   breakpoint configuration and raises SIGUSR1 at the end of each phase. */

#if defined(__i386__)
#define CX ecx
#else
#define CX rcx
#endif

#define DR_STEP 0x4000
#define DR_TRAP_BITS 0xf

#define REP_BUF_SIZE 16384
#define REP_WATCH_OFFSET 1000
#define LOOP_BUF_SIZE 1000

static const char phases[] = "abcdefghijk";
/* The number of SIGTRAPs the parent expects in each phase */
static const int expected_traps[] = { 3, 3, 1, 2, 2, 3, 1, 2, 1, 1, 2 };

static volatile unsigned char watch_b;
static volatile uint32_t watch_c = 1234;
static volatile unsigned char watch_d;
static volatile unsigned char watch_e;
static volatile unsigned char watch_f;
static volatile unsigned char watch_h;
static char rep_buf[REP_BUF_SIZE];
static volatile unsigned char loop_buf[LOOP_BUF_SIZE];
static volatile unsigned char watch_k[4] __attribute__((aligned(4)));

extern char e_second[];
extern char e_after[];
extern char h_store[];
extern char h_after[];
extern char g_rep[];

static int __attribute__((noinline)) exec_target(int x) { return x * 3 + 1; }

static int __attribute__((noinline)) exec_target2(int x) { return x + 7; }

static int __attribute__((noinline)) run_phase(char phase, int acc) {
  int i;
  switch (phase) {
    case 'a':
      /* An execute breakpoint on a function called three times */
      for (i = 0; i < 3; ++i) {
        acc = exec_target(acc);
      }
      break;
    case 'b':
      /* A write watchpoint written three times */
      for (i = 0; i < 3; ++i) {
        watch_b = (unsigned char)(acc + i);
        acc += watch_b;
      }
      break;
    case 'c':
      /* A read/write watchpoint, read */
      acc += watch_c;
      break;
    case 'd':
      /* A write watchpoint and an execute breakpoint at once */
      watch_d = 9;
      acc = exec_target2(acc) + watch_d;
      break;
    case 'e':
      /* Two traps with no branch between them */
      __asm__ __volatile__("movb $1,%0\n\t"
                           ".globl e_second\n\t"
                           "e_second:\n\t"
                           "movb $2,%0\n\t"
                           ".globl e_after\n\t"
                           "e_after:\n\t"
                           "nop\n\t"
                           : "=m"(watch_e)
                           :
                           : "memory");
      acc += watch_e;
      break;
    case 'f':
      /* A write watchpoint, then an execute breakpoint at the pc where the
         tracee stopped for it, which the second iteration reaches again */
      for (i = 0; i < 2; ++i) {
        watch_f = 3;
        acc += watch_f;
      }
      break;
    case 'g': {
      /* A write watchpoint in the middle of a rep stosb */
      void* dst = rep_buf;
      size_t n = sizeof(rep_buf);
      __asm__ __volatile__(".globl g_rep\n\t"
                           "g_rep:\n\t"
                           "rep stosb\n\t"
                           : "+D"(dst), "+c"(n)
                           : "a"(0x5a)
                           : "memory");
      test_assert(n == 0);
      acc += rep_buf[REP_WATCH_OFFSET] + rep_buf[sizeof(rep_buf) - 1];
      break;
    }
    case 'h':
      /* An execute breakpoint, then a singlestep onto a store to a watched
         byte */
      __asm__ __volatile__(".globl h_store\n\t"
                           "h_store:\n\t"
                           "movb $5,%0\n\t"
                           ".globl h_after\n\t"
                           "h_after:\n\t"
                           "nop\n\t"
                           : "=m"(watch_h)
                           :
                           : "memory");
      acc += watch_h;
      break;
    case 'i':
      /* An int3 */
      __asm__ __volatile__("int3\n\t");
      acc += 1;
      break;
    case 'j':
      /* A write watchpoint on the last byte a loop stores to */
      for (i = 0; i < LOOP_BUF_SIZE; ++i) {
        loop_buf[i] = (unsigned char)i;
      }
      acc += loop_buf[LOOP_BUF_SIZE - 1];
      break;
    case 'k':
      /* A write watchpoint, then a debug register write that the kernel can
         reject (see main()). The second trap comes at the second or the
         third store. */
      watch_k[0] = 1;
      watch_k[0] = 2;
      watch_k[1] = 3;
      acc += watch_k[0] + watch_k[1];
      break;
  }
  return acc;
}

static pid_t child;

static void arm(char phase) {
  ptrace_poke_x86_debug_reg(child, 7, 0);
  switch (phase) {
    case 'a':
      ptrace_poke_x86_debug_reg(child, 0, (uintptr_t)exec_target);
      ptrace_poke_x86_debug_reg(child, 7,
                                DR7_SLOT(0, DR7_TYPE_EXEC, DR7_LEN_1));
      break;
    case 'b':
      ptrace_poke_x86_debug_reg(child, 0, (uintptr_t)&watch_b);
      ptrace_poke_x86_debug_reg(child, 7,
                                DR7_SLOT(0, DR7_TYPE_WRITE, DR7_LEN_1));
      break;
    case 'c':
      ptrace_poke_x86_debug_reg(child, 0, (uintptr_t)&watch_c);
      ptrace_poke_x86_debug_reg(child, 7, DR7_SLOT(0, DR7_TYPE_RW, DR7_LEN_4));
      break;
    case 'd':
      ptrace_poke_x86_debug_reg(child, 1, (uintptr_t)exec_target2);
      ptrace_poke_x86_debug_reg(child, 2, (uintptr_t)&watch_d);
      ptrace_poke_x86_debug_reg(child, 7,
                                DR7_SLOT(1, DR7_TYPE_EXEC, DR7_LEN_1) |
                                    DR7_SLOT(2, DR7_TYPE_WRITE, DR7_LEN_1));
      break;
    case 'e':
      ptrace_poke_x86_debug_reg(child, 3, (uintptr_t)&watch_e);
      ptrace_poke_x86_debug_reg(child, 7,
                                DR7_SLOT(3, DR7_TYPE_WRITE, DR7_LEN_1));
      break;
    case 'f':
      ptrace_poke_x86_debug_reg(child, 0, (uintptr_t)&watch_f);
      ptrace_poke_x86_debug_reg(child, 7,
                                DR7_SLOT(0, DR7_TYPE_WRITE, DR7_LEN_1));
      break;
    case 'g':
      ptrace_poke_x86_debug_reg(child, 0,
                                (uintptr_t)&rep_buf[REP_WATCH_OFFSET]);
      ptrace_poke_x86_debug_reg(child, 7,
                                DR7_SLOT(0, DR7_TYPE_WRITE, DR7_LEN_1));
      break;
    case 'h':
      ptrace_poke_x86_debug_reg(child, 0, (uintptr_t)h_store);
      ptrace_poke_x86_debug_reg(child, 7,
                                DR7_SLOT(0, DR7_TYPE_EXEC, DR7_LEN_1));
      break;
    case 'i':
      break;
    case 'j':
      ptrace_poke_x86_debug_reg(child, 0,
                                (uintptr_t)&loop_buf[LOOP_BUF_SIZE - 1]);
      ptrace_poke_x86_debug_reg(child, 7,
                                DR7_SLOT(0, DR7_TYPE_WRITE, DR7_LEN_1));
      break;
    case 'k':
      ptrace_poke_x86_debug_reg(child, 0, (uintptr_t)watch_k);
      ptrace_poke_x86_debug_reg(child, 7,
                                DR7_SLOT(0, DR7_TYPE_WRITE, DR7_LEN_4));
      break;
  }
}

static void check_trap(char phase, int trap, struct user_regs_struct* regs,
                       int code, uintptr_t dr6) {
  uintptr_t ip = regs->IP;
  switch (phase) {
    case 'a':
      test_assert(code == TRAP_HWBKPT && dr6 == 0x1);
      test_assert(ip == (uintptr_t)exec_target);
      break;
    case 'b':
    case 'c':
    case 'j':
    case 'k':
      test_assert(code == TRAP_HWBKPT && dr6 == 0x1);
      break;
    case 'd':
      test_assert(code == TRAP_HWBKPT);
      if (trap == 0) {
        test_assert(dr6 == 0x4);
      } else {
        test_assert(dr6 == 0x2);
        test_assert(ip == (uintptr_t)exec_target2);
      }
      break;
    case 'e':
      test_assert(code == TRAP_HWBKPT && dr6 == 0x8);
      test_assert(ip == (uintptr_t)(trap == 0 ? e_second : e_after));
      break;
    case 'f':
      test_assert(code == TRAP_HWBKPT && dr6 == 0x1);
      break;
    case 'g':
      test_assert(code == TRAP_HWBKPT && dr6 == 0x1);
      test_assert(ip == (uintptr_t)g_rep);
      /* The trap can come some iterations after the one that wrote the
         watched byte */
      test_assert(regs->CX > 0 &&
                  regs->CX <= REP_BUF_SIZE - REP_WATCH_OFFSET - 1);
      break;
    case 'h':
      if (trap == 0) {
        test_assert(code == TRAP_HWBKPT && dr6 == 0x1);
        test_assert(ip == (uintptr_t)h_store);
      } else {
        test_assert(code == TRAP_TRACE && dr6 == (DR_STEP | 0x1));
        test_assert(ip == (uintptr_t)h_after);
      }
      break;
    case 'i':
      test_assert(code == SI_KERNEL);
      break;
  }
}

int main(void) {
  int status;
  int pipe_fds[2];
  const char* phase = phases;
  int traps = 0;
  uintptr_t f_ip = 0;
  int k_moved = 0;

  test_assert(0 == pipe(pipe_fds));

  if (0 == (child = fork())) {
    char ch;
    const char* p;
    int acc = 1;
    test_assert(1 == read(pipe_fds[0], &ch, 1));
    for (p = phases; *p; ++p) {
      acc = run_phase(*p, acc);
      raise(SIGUSR1);
    }
    return 77;
  }
  test_assert(child > 1);

  test_assert(0 == ptrace(PTRACE_ATTACH, child, NULL, NULL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == ((SIGSTOP << 8) | 0x7f));
  test_assert(1 == write(pipe_fds[1], "x", 1));

  arm(*phase);
  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
  while (1) {
    struct user_regs_struct regs;
    siginfo_t si;
    uintptr_t dr6;
    enum __ptrace_request resume = PTRACE_CONT;

    test_assert(child == waitpid(child, &status, 0));
    if (WIFEXITED(status)) {
      test_assert(WEXITSTATUS(status) == 77);
      break;
    }
    test_assert(WIFSTOPPED(status));
    if (WSTOPSIG(status) == SIGUSR1) {
      test_assert(traps == expected_traps[phase - phases]);
      atomic_printf("phase %c: %d traps\n", *phase, traps);
      ptrace_poke_x86_debug_reg(child, 7, 0);
      traps = 0;
      ++phase;
      if (*phase) {
        arm(*phase);
      }
      test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
      continue;
    }

    test_assert(WSTOPSIG(status) == SIGTRAP);
    test_assert(*phase);
    ptrace_getregs(child, &regs);
    test_assert(0 == ptrace(PTRACE_GETSIGINFO, child, NULL, &si));
    test_assert(si.si_signo == SIGTRAP);
    dr6 = *phase == 'i'
              ? 0
              : ptrace_peek_x86_debug_reg(child, 6) & (DR_STEP | DR_TRAP_BITS);
    check_trap(*phase, traps, &regs, si.si_code, dr6);
    ptrace_poke_x86_debug_reg(child, 6, 0);

    if (*phase == 'f') {
      if (traps == 0) {
        /* Arm an execute breakpoint where the tracee stopped. It traps
           again before running anything, and in the second iteration. */
        f_ip = regs.IP;
        ptrace_poke_x86_debug_reg(child, 7, 0);
        ptrace_poke_x86_debug_reg(child, 0, f_ip);
        ptrace_poke_x86_debug_reg(child, 7,
                                  DR7_SLOT(0, DR7_TYPE_EXEC, DR7_LEN_1));
      } else {
        test_assert((uintptr_t)regs.IP == f_ip);
        if (traps == 2) {
          ptrace_poke_x86_debug_reg(child, 7, 0);
        }
      }
    }
    if (*phase == 'h' && traps == 0) {
      /* Watch the byte the instruction at the breakpoint stores to and
         singlestep over it */
      ptrace_poke_x86_debug_reg(child, 7, 0);
      ptrace_poke_x86_debug_reg(child, 0, (uintptr_t)&watch_h);
      ptrace_poke_x86_debug_reg(child, 7,
                                DR7_SLOT(0, DR7_TYPE_WRITE, DR7_LEN_1));
      resume = PTRACE_SINGLESTEP;
    }
    if (*phase == 'k') {
      if (traps == 0) {
        /* Disable DR0 but leave its 4-byte length, and move it to an address
           that isn't 4-byte aligned. The kernel can reject that address
           (https://bugzilla.kernel.org/show_bug.cgi?id=200965); then DR0
           keeps its address. Then enable DR0 with 1 byte. */
        ptrace_poke_x86_debug_reg(
            child, 7, DR7_TYPE(0, DR7_TYPE_WRITE) | DR7_LEN(0, DR7_LEN_4));
        errno = 0;
        k_moved =
            0 == ptrace(PTRACE_POKEUSER, child, (void*)x86_debug_reg_offset(0),
                        (void*)&watch_k[1]);
        test_assert(k_moved || errno == EINVAL);
        ptrace_poke_x86_debug_reg(child, 7,
                                  DR7_SLOT(0, DR7_TYPE_WRITE, DR7_LEN_1));
      } else {
        /* The store to the byte DR0 watches trapped */
        long word;
        errno = 0;
        word = ptrace(PTRACE_PEEKDATA, child, (void*)watch_k, NULL);
        test_assert(errno == 0);
        test_assert(((unsigned char*)&word)[0] == 2);
        test_assert(((unsigned char*)&word)[1] == (k_moved ? 3 : 0));
      }
    }
    ++traps;
    test_assert(0 == ptrace(resume, child, NULL, NULL));
  }
  test_assert(!*phase);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
