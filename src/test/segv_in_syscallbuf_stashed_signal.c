/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* As in segv_in_syscallbuf, a buffered read() into a read-only page, but a
   timer's SIGUSR1 arrives while the task is in the syscallbuf code before
   the read(), so under rr that signal waits until the task leaves the
   syscallbuf code. The SIGSEGV that the syscallbuf code then raises must
   still reach the program's handler, which makes the page writable; the
   read() then fails with EFAULT or returns the first byte, as without rr,
   and the SIGUSR1 handler runs once. */

static char* page;
static size_t page_size;
static int segv_count;
static int usr1_count;

static void segv_handler(__attribute__((unused)) int sig,
                         __attribute__((unused)) siginfo_t* si,
                         __attribute__((unused)) void* p) {
  __atomic_fetch_add(&segv_count, 1, __ATOMIC_SEQ_CST);
  test_assert(0 == mprotect(page, page_size, PROT_READ | PROT_WRITE));
}

static void usr1_handler(__attribute__((unused)) int sig) {
  __atomic_fetch_add(&usr1_count, 1, __ATOMIC_SEQ_CST);
}

int main(void) {
  struct sigaction sa;
  struct sigevent sevp;
  timer_t id;
  struct itimerspec timeout = { { 0, 0 }, { 0, 1000000 } };
  struct syscall_info call;
  SyscallWrapper delayed_syscall = get_delayed_syscall();
  int pipefds[2];
  char ch;

  page_size = sysconf(_SC_PAGESIZE);
  page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(page != MAP_FAILED);
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = segv_handler;
  sa.sa_flags = SA_SIGINFO;
  test_assert(0 == sigaction(SIGSEGV, &sa, NULL));
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = usr1_handler;
  sa.sa_flags = SA_RESTART;
  test_assert(0 == sigaction(SIGUSR1, &sa, NULL));

  test_assert(0 == pipe(pipefds));
  call.no = SYS_read;
  call.args[0] = pipefds[0];
  call.args[1] = (long)page;
  call.args[2] = 1;
  call.args[3] = 0;
  call.args[4] = 0;
  call.args[5] = 0;
  /* Let rr patch the syscall site. */
  test_assert(1 == write(pipefds[1], "a", 1));
  delayed_syscall(&call);
  test_assert(page[0] == 'a');

  test_assert(2 == write(pipefds[1], "cd", 2));
  test_assert(0 == mprotect(page, page_size, PROT_READ));
  sevp.sigev_notify = SIGEV_SIGNAL;
  sevp.sigev_signo = SIGUSR1;
  test_assert(0 == timer_create(CLOCK_MONOTONIC, &sevp, &id));
  /* A traced syscall flushes the syscallbuf, so the read() gets the first
     record. */
  syscall(SYS_getsid, 0);
  /* Under rr, the syscallbuf code spins for a while before it makes the
     read(), and the timer fires then. */
  test_assert(0 == timer_settime(id, 0, &timeout, NULL));
  delayed_syscall(&call);
  test_assert(__atomic_load_n(&segv_count, __ATOMIC_SEQ_CST) <= 1);
  test_assert(0 == mprotect(page, page_size, PROT_READ | PROT_WRITE));
  if (page[0] == 'a') {
    /* The read() failed with EFAULT and left the 'c' in the pipe. */
    test_assert(0 == __atomic_load_n(&segv_count, __ATOMIC_SEQ_CST));
    test_assert(1 == read(pipefds[0], &ch, 1));
    test_assert(ch == 'c');
  } else {
    test_assert(page[0] == 'c');
  }
  test_assert(1 == read(pipefds[0], &ch, 1));
  test_assert(ch == 'd');

  while (__atomic_load_n(&usr1_count, __ATOMIC_SEQ_CST) == 0) {
    sched_yield();
  }
  test_assert(1 == __atomic_load_n(&usr1_count, __ATOMIC_SEQ_CST));

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
