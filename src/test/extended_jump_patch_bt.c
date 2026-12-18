/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

static int fds[2];

static void handler(__attribute__((unused)) int sig) {}

static void* reader(__attribute__((unused)) void* p) {
  char c;
  ssize_t ret;
  /* With the syscallbuf, this blocks in an extended jump patch. SIGUSR1
     interrupts the first read() there. */
  do {
    ret = read(fds[0], &c, 1);
  } while (ret < 0 && errno == EINTR);
  test_assert(1 == ret);
  return NULL;
}

static void breakpoint(void) {}
static void breakpoint2(void) {}

int main(void) {
  pthread_t thread;
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = handler;
  test_assert(0 == sigaction(SIGUSR1, &sa, NULL));
  test_assert(0 == pipe(fds));
  pthread_create(&thread, NULL, reader, NULL);
  /* Let the reader block in read(). */
  usleep(500000);
  breakpoint();
  pthread_kill(thread, SIGUSR1);
  /* Let the reader block in read() again. */
  usleep(500000);
  breakpoint2();
  test_assert(1 == write(fds[1], "x", 1));
  pthread_join(thread, NULL);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
