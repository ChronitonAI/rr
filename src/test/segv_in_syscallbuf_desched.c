/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* As in segv_in_syscallbuf, buffered syscalls with arguments in pages the
   program can't access, but each one gets a desched signal right after the
   syscallbuf arms the desched event. So under rr, the SIGSEGV that the
   syscallbuf code raises comes while rr advances the task through the
   buffered syscall:
   - a recvfrom() whose (unused) addrlen can't be read raises it before the
     syscall, when the syscallbuf copies *addrlen into its record;
   - a read() into a read-only page raises it after the syscall, when the
     syscallbuf copies the data out of its record.
   The handler makes the page accessible and returns. Then each syscall must
   work as it does without rr: the recvfrom() returns the data, and the
   read() fails with EFAULT or returns the first byte. The wrapper that sends
   the desched signal doesn't return the syscall's result, so the test checks
   the data that the syscalls leave. */

static char* page;
static size_t page_size;
static int segv_count;

static void handler(__attribute__((unused)) int sig,
                    __attribute__((unused)) siginfo_t* si,
                    __attribute__((unused)) void* p) {
  __atomic_fetch_add(&segv_count, 1, __ATOMIC_SEQ_CST);
  test_assert(0 == mprotect(page, page_size, PROT_READ | PROT_WRITE));
}

static void check_recvfrom(SyscallWrapper spurious_desched_syscall) {
  socklen_t* addrlen = (socklen_t*)page;
  int sockfds[2];
  char buf[16];
  struct syscall_info call;

  test_assert(0 == socketpair(AF_UNIX, SOCK_STREAM, 0, sockfds));
  call.no = SYS_recvfrom;
  call.args[0] = sockfds[0];
  call.args[1] = (long)buf;
  call.args[2] = sizeof(buf);
  call.args[3] = 0;
  call.args[4] = 0;
  call.args[5] = (long)addrlen;

  /* Let rr patch the syscall site. */
  *addrlen = 0;
  test_assert(1 == write(sockfds[1], "a", 1));
  spurious_desched_syscall(&call);

  __atomic_store_n(&segv_count, 0, __ATOMIC_SEQ_CST);
  buf[0] = 0;
  test_assert(1 == write(sockfds[1], "x", 1));
  test_assert(0 == mprotect(page, page_size, PROT_NONE));
  /* A traced syscall flushes the syscallbuf, so the recvfrom() gets the
     first record. The same goes for the read() below. */
  syscall(SYS_getsid, 0);
  spurious_desched_syscall(&call);
  test_assert(__atomic_load_n(&segv_count, __ATOMIC_SEQ_CST) <= 1);
  /* Without a source address buffer, the kernel doesn't access addrlen. */
  test_assert(buf[0] == 'x');
  test_assert(0 == mprotect(page, page_size, PROT_READ | PROT_WRITE));
  test_assert(0 == close(sockfds[0]));
  test_assert(0 == close(sockfds[1]));
}

static void check_read(SyscallWrapper spurious_desched_syscall) {
  int pipefds[2];
  struct syscall_info call;
  char ch;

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
  spurious_desched_syscall(&call);
  test_assert(page[0] == 'a');

  __atomic_store_n(&segv_count, 0, __ATOMIC_SEQ_CST);
  test_assert(2 == write(pipefds[1], "cd", 2));
  test_assert(0 == mprotect(page, page_size, PROT_READ));
  syscall(SYS_getsid, 0);
  spurious_desched_syscall(&call);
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
  test_assert(0 == close(pipefds[0]));
  test_assert(0 == close(pipefds[1]));
}

int main(void) {
  struct sigaction sa;
  SyscallWrapper spurious_desched_syscall = get_spurious_desched_syscall();

  page_size = sysconf(_SC_PAGESIZE);
  page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(page != MAP_FAILED);
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = handler;
  sa.sa_flags = SA_SIGINFO;
  test_assert(0 == sigaction(SIGSEGV, &sa, NULL));

  check_recvfrom(spurious_desched_syscall);
  check_read(spurious_desched_syscall);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
