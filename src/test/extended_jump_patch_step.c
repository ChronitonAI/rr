/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

static void breakpoint(void) {}

int main(void) {
  /* rr patches the syscall instruction in syscall() at its first use. */
  syscall(SYS_getpid);
  breakpoint();
  /* The debugger steps through syscall() from here. The syscallbuf buffers
     getpid. It bails out of getpgid, which then runs at the syscall
     instruction of the extended jump patch. */
  test_assert(syscall(SYS_getpid) > 0);
  test_assert(syscall(SYS_getpgid, 0) >= 0);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
