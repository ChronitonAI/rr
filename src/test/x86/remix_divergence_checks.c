/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* A deterministic signal (raised by the instruction given as argument: ud2,
   int3 or hlt), a trapped instruction and buffered syscalls, for checking
   that remix replays notice when they diverge at any of them. See
   remix_divergence_checks.run. */

#ifdef __x86_64__
static void skip_instruction(int sig, __attribute__((unused)) siginfo_t* si,
                             void* user) {
  ucontext_t* ctx = (ucontext_t*)user;
  switch (sig) {
    case SIGILL: /* ud2 */
      ctx->uc_mcontext.gregs[REG_RIP] += 2;
      break;
    case SIGSEGV: /* hlt */
      ctx->uc_mcontext.gregs[REG_RIP] += 1;
      break;
    default: /* int3 leaves RIP after itself */
      break;
  }
}
#endif

int main(__attribute__((unused)) int argc,
         __attribute__((unused)) char** argv) {
#ifdef __x86_64__
  const char* insn = argc > 1 ? argv[1] : "ud2";
  struct sigaction sa;
  long ret;
  uint32_t lo, hi, aux;
  int i;

  sa.sa_sigaction = skip_instruction;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO;
  test_assert(0 == sigaction(SIGILL, &sa, NULL));
  test_assert(0 == sigaction(SIGTRAP, &sa, NULL));
  test_assert(0 == sigaction(SIGSEGV, &sa, NULL));

  /* Buffered syscalls. */
  for (i = 0; i < 10; ++i) {
    test_assert(getpid() > 0);
    test_assert(getppid() > 0);
  }

  /* A traced syscall (this syscall instruction isn't patched) shortly
     followed by an instruction that raises a signal, so RSI keeps its value
     from the syscall to the signal, and the replay has to execute something
     in between. */
  if (!strcmp(insn, "ud2")) {
    __asm__ __volatile__("mov $0x1234,%%rsi\n\t"
                         "syscall\n\t"
                         "nop\n\t"
                         "ud2\n\t"
                         : "=a"(ret)
                         : "a"(SYS_gettid)
                         : "rsi", "rcx", "r11", "memory");
  } else if (!strcmp(insn, "int3")) {
    __asm__ __volatile__("mov $0x1234,%%rsi\n\t"
                         "syscall\n\t"
                         "nop\n\t"
                         "int3\n\t"
                         : "=a"(ret)
                         : "a"(SYS_gettid)
                         : "rsi", "rcx", "r11", "memory");
  } else {
    test_assert(!strcmp(insn, "hlt"));
    __asm__ __volatile__("mov $0x1234,%%rsi\n\t"
                         "syscall\n\t"
                         "nop\n\t"
                         "hlt\n\t"
                         : "=a"(ret)
                         : "a"(SYS_gettid)
                         : "rsi", "rcx", "r11", "memory");
  }
  test_assert(ret == getpid());

  /* rr traps RDTSCP and records its results. */
  __asm__ __volatile__("mov $0x5678,%%rsi\n\t"
                       "rdtscp\n\t"
                       : "=a"(lo), "=d"(hi), "=c"(aux)
                       :
                       : "rsi", "memory");
  test_assert(lo || hi);
#endif

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
