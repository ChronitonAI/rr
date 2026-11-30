/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* Run code in memory that is writable and executable at the same time, in
   several kinds of mappings: rewrite the code, make the memory read-only
   for real, then writable again with new code. Every step is followed by a
   syscall, where rr can check its model of the memory map against the
   kernel's (--check-cached-mmaps). */

typedef int (*Func)(void);

#define NUM_PAGES 3

static char data_pages[NUM_PAGES * PAGE_SIZE]
    __attribute__((aligned(PAGE_SIZE))) = { 1 };
static char bss_pages[NUM_PAGES * PAGE_SIZE]
    __attribute__((aligned(PAGE_SIZE)));

static void syscall_point(void) {
  /* Not handled by the syscall buffer, so this is always a syscall event. */
  sched_yield();
}

static void write_code(char* p, int value) {
  p[0] = 0xb8; // mov $value,%eax
  memcpy(p + 1, &value, sizeof(value));
  p[5] = 0xc3; // ret
}

static int run(char* p) {
  int ret = ((Func)p)();
  syscall_point();
  return ret;
}

static void write_and_run(char* p, int value) {
  write_code(p, value);
  test_assert(value == run(p));
}

static void protect(char* p, size_t size, int prot) {
  test_assert(0 == mprotect(p, size, prot));
  syscall_point();
}

/* |pages| is NUM_PAGES pages of memory that is readable, writable and
   executable. */
static void test_pages(char* pages) {
  char* first = pages;
  char* last = pages + (NUM_PAGES - 1) * PAGE_SIZE;
  char* last_end = last + PAGE_SIZE - 6;
  char* crossing = first + PAGE_SIZE - 3;

  /* Code in the first and last pages, but not the one between. */
  write_and_run(first, 1);
  write_and_run(last_end, 2);
  /* Rewrite the code. */
  write_and_run(first, 3);
  /* Code crossing from the first page into the second. */
  write_and_run(crossing, 4);
  test_assert(2 == run(last_end));

  /* Make the last page read-only for real, then writable again. */
  protect(last, PAGE_SIZE, PROT_READ | PROT_EXEC);
  test_assert(2 == run(last_end));
  protect(last, PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC);
  test_assert(2 == run(last_end));
  write_and_run(last_end, 5);
  test_assert(4 == run(crossing));

  /* Make all pages read-only for real, then writable again with new code. */
  protect(pages, NUM_PAGES * PAGE_SIZE, PROT_READ | PROT_EXEC);
  test_assert(3 == run(first));
  test_assert(5 == run(last_end));
  protect(pages, NUM_PAGES * PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC);
  write_and_run(first, 6);
  write_and_run(crossing, 7);
  write_and_run(last_end, 8);

  /* Not executable anymore. */
  protect(pages, NUM_PAGES * PAGE_SIZE, PROT_READ | PROT_WRITE);
}

/* Make the NUM_PAGES pages at |pages| readable, writable and executable (if
   the system allows that) and test them. */
static void test_mprotected_pages(char* pages) {
  if (mprotect(pages, NUM_PAGES * PAGE_SIZE,
               PROT_READ | PROT_WRITE | PROT_EXEC) < 0) {
    test_assert(errno == EACCES || errno == EPERM);
    atomic_puts("WX memory not supported here?");
    return;
  }
  syscall_point();
  test_pages(pages);
}

int main(void) {
  char stack[(NUM_PAGES + 1) * PAGE_SIZE];
  char* p;

  p = mmap(NULL, NUM_PAGES * PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC,
           MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if (p == MAP_FAILED && (errno == EPERM || errno == EACCES)) {
    atomic_puts("WX memory not supported?");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  test_assert(p != MAP_FAILED);
  syscall_point();
  test_pages(p);
  test_assert(0 == munmap(p, NUM_PAGES * PAGE_SIZE));

  p = mmap(NULL, NUM_PAGES * PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC,
           MAP_ANONYMOUS | MAP_SHARED, -1, 0);
  test_assert(p != MAP_FAILED);
  syscall_point();
  test_pages(p);
  test_assert(0 == munmap(p, NUM_PAGES * PAGE_SIZE));

  test_mprotected_pages(data_pages);
  test_mprotected_pages(bss_pages);
  p = (char*)(((uintptr_t)stack + PAGE_SIZE - 1) & ~(uintptr_t)(PAGE_SIZE - 1));
  test_mprotected_pages(p);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
