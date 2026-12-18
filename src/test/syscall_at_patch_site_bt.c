/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

static int fds[2];
static int child_fds[2];
static pid_t child;

static void* reader(__attribute__((unused)) void* p) {
  char c;
  /* The syscallbuf buffers read(). When it blocks, rr aborts it and the
     read is performed after the syscallbuf code has unwound. */
  test_assert(1 == read(fds[0], &c, 1));
  return NULL;
}

static void* waiter(__attribute__((unused)) void* p) {
  int status;
  /* The syscallbuf doesn't buffer wait4: it bails out. */
  test_assert(child == waitpid(child, &status, 0));
  test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 77);
  return NULL;
}

static void breakpoint0(void) {}
static void breakpoint(void) {}

int main(void) {
  pthread_t threads[2];
  char c;
  test_assert(0 == pipe(fds));
  test_assert(0 == pipe(child_fds));
  child = fork();
  if (!child) {
    test_assert(1 == read(child_fds[0], &c, 1));
    return 77;
  }
  pthread_create(&threads[0], NULL, reader, NULL);
  pthread_create(&threads[1], NULL, waiter, NULL);
  /* Let the threads block. */
  usleep(500000);
  breakpoint0();
  usleep(200000);
  breakpoint();
  test_assert(1 == write(fds[1], "x", 1));
  test_assert(1 == write(child_fds[1], "x", 1));
  pthread_join(threads[0], NULL);
  pthread_join(threads[1], NULL);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
