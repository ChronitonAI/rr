/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* The reader thread blocks in a read() made through syscall(). With the
   syscallbuf, it blocks at the syscall instruction of the extended jump
   patch, where syscall() keeps its return address at the top of the stack
   on x86-64. The getpid() through the same syscall instruction lets rr patch
   it first. */

static int fds[2];
static pid_t reader_tid;

static void* reader(__attribute__((unused)) void* p) {
  char ch;
  syscall(SYS_getpid);
  __atomic_store_n(&reader_tid, sys_gettid(), __ATOMIC_SEQ_CST);
  test_assert(1 == syscall(SYS_read, fds[0], &ch, 1));
  return NULL;
}

static void breakpoint(void) {
  int break_here = 1;
  (void)break_here;
}

int main(void) {
  pthread_t thread;
  pid_t tid;

  test_assert(0 == pipe(fds));
  test_assert(0 == pthread_create(&thread, NULL, reader, NULL));
  while (!(tid = __atomic_load_n(&reader_tid, __ATOMIC_SEQ_CST))) {
    sched_yield();
  }
  wait_for_task_asleep_in_syscall(tid, SYS_read, fds[0]);
  breakpoint();
  test_assert(1 == write(fds[1], "x", 1));
  test_assert(0 == pthread_join(thread, NULL));
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
