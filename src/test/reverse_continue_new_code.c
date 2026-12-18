/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#if defined(__i386__) || defined(__x86_64__)
static const unsigned char forty_two[] = {
  0xb8, 0x2a, 0x00, 0x00, 0x00, // MOV EAX,42
  0xc3                          // RET
};
#else
static const unsigned char forty_two[] = {
  0x40, 0x05, 0x80, 0x52, // MOV W0,#42
  0xc0, 0x03, 0x5f, 0xd6  // RET
};
#endif

/* |forty_two|, mapped where a data page was mapped before. */
static char* code;

static __attribute__((noinline)) void data_mapped(void) {
  int break_here = 1;
  (void)break_here;
}

static __attribute__((noinline)) void breakpoint(void) {
  int break_here = 1;
  (void)break_here;
}

int main(void) {
  size_t page_size = sysconf(_SC_PAGESIZE);
  char* p = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(p != MAP_FAILED);
  memset(p, 0x5a, page_size);
  data_mapped();
  /* A breakpoint instruction at |code| would change this. */
  test_assert(__atomic_load_n(p, __ATOMIC_SEQ_CST) == 0x5a);
  test_assert(0 == munmap(p, page_size));

  int fd = open("code", O_RDWR | O_CREAT | O_TRUNC, 0700);
  test_assert(fd >= 0);
  test_assert(0 == unlink("code"));
  test_assert(0 == ftruncate(fd, page_size));
  test_assert((ssize_t)sizeof(forty_two) ==
              pwrite(fd, forty_two, sizeof(forty_two), 0));
  test_assert(p == mmap(p, page_size, PROT_READ | PROT_EXEC,
                        MAP_PRIVATE | MAP_FIXED, fd, 0));
  __atomic_store_n(&code, p, __ATOMIC_SEQ_CST);
  test_assert(42 == ((int (*)(void))p)());
  breakpoint();

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
