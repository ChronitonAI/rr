/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* A syscall wrapper whose syscall instruction rr patches, at its first use,
   with a jump to an extended jump patch. On x86 the patched code also
   includes the cmp after the syscall instruction. The padding keeps rr's
   search for branches into the patched code from finding any. It has its
   own section so that it doesn't get the line info of the code before it. */
long patched_syscall(long no);
#if defined(__x86_64__)
asm(".pushsection .text.patched_syscall, \"ax\", @progbits\n"
    ".p2align 8\n"
    ".fill 128, 1, 0xcc\n"
    ".globl patched_syscall\n"
    ".type patched_syscall, @function\n"
    "patched_syscall:\n"
    ".cfi_startproc\n"
    "mov %rdi, %rax\n"
    "syscall\n"
    "cmp $-4095, %rax\n"
    "ret\n"
    ".cfi_endproc\n"
    ".size patched_syscall, .-patched_syscall\n"
    ".fill 160, 1, 0xcc\n"
    ".popsection\n");
#define SYSCALL_OFFSET 3
#define NEXT_OFFSET 5
#define END_OFFSET 11
#elif defined(__i386__)
asm(".pushsection .text.patched_syscall, \"ax\", @progbits\n"
    ".p2align 8\n"
    ".fill 128, 1, 0xcc\n"
    ".globl patched_syscall\n"
    ".type patched_syscall, @function\n"
    "patched_syscall:\n"
    ".cfi_startproc\n"
    "mov 4(%esp), %eax\n"
    "int $0x80\n"
    "cmp $-4095, %eax\n"
    "ret\n"
    ".cfi_endproc\n"
    ".size patched_syscall, .-patched_syscall\n"
    ".fill 160, 1, 0xcc\n"
    ".popsection\n");
#define SYSCALL_OFFSET 4
#define NEXT_OFFSET 6
#define END_OFFSET 11
#elif defined(__aarch64__)
asm(".pushsection .text.patched_syscall, \"ax\", @progbits\n"
    ".p2align 4\n"
    ".globl patched_syscall\n"
    ".type patched_syscall, @function\n"
    "patched_syscall:\n"
    ".cfi_startproc\n"
    "mov x8, x0\n"
    "svc #0\n"
    "ret\n"
    ".cfi_endproc\n"
    ".size patched_syscall, .-patched_syscall\n"
    ".popsection\n");
#define SYSCALL_OFFSET 4
/* Only the svc instruction is patched. */
#define NEXT_OFFSET 8
#define END_OFFSET 8
#else
#error unsupported architecture
#endif

/* The extended jump patch saves the stack pointer in the preload thread
   locals (stub_scratch_1 in preload_interface.h), where the syscall hook
   leaves the return address, so a watchpoint there stops a thread in the
   patch. On aarch64 the patch saves x15 and x30 at stub_scratch_2's offset
   from x8, which then holds the thread locals' address plus the syscall
   number; the saved x30 is the return address into main, which differs
   from that of the getpid() before it. */
#if defined(__x86_64__)
#define STUB_SCRATCH 0x70001010
#elif defined(__i386__)
#define STUB_SCRATCH 0x70001008
#elif defined(__aarch64__)
#define STUB_SCRATCH (0x70010000 + 104 + 8 + SYS_getpid)
#endif
/* aarch64 watchpoints trigger before the store. The debugger then
   single-steps the store, which in the patch takes the thread to the end of
   the patched code, where it reports the watchpoint. */
#if defined(__aarch64__)
#define WATCHPOINT_STOPS_IN_PATCH 0
#else
#define WATCHPOINT_STOPS_IN_PATCH 1
#endif

/* For the debugger scripts: the syscall instruction, the instruction after
   it and the end of the patched code. */
char* const syscall_insn = (char*)patched_syscall + SYSCALL_OFFSET;
char* const next_insn = (char*)patched_syscall + NEXT_OFFSET;
char* const patch_end = (char*)patched_syscall + END_OFFSET;
const uintptr_t stub_scratch = STUB_SCRATCH;
const int watchpoint_stops_in_patch = WATCHPOINT_STOPS_IN_PATCH;

static void breakpoint(void) {}

int main(void) {
  int i;
  for (i = 0; i < 3; ++i) {
    long ret;
    breakpoint();
    /* No other syscall between the breakpoint and this one. */
    ret = patched_syscall(SYS_getpid);
    test_assert(ret == getpid());
  }
  /* The syscallbuf buffers getpid, but bails out of sched_yield, which then
     runs at the extended jump patch's syscall instruction and the copies of
     the instructions after it. */
  breakpoint();
  test_assert(patched_syscall(SYS_sched_yield) == 0);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
