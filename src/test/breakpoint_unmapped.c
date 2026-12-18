/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* The debugger script puts a breakpoint at page + BP_OFFSET while the page
   is mapped, then lets the program unmap the page and map a new one at the
   same address. The pages are executable so that reverse execution puts the
   breakpoint into them too. */
#define BP_OFFSET 64

static char* page;

static __attribute__((noinline)) void mapped(void) {
  int break_here = 1;
  (void)break_here;
}

static __attribute__((noinline)) void remapped(void) {
  int break_here = 1;
  (void)break_here;
}

static __attribute__((noinline)) void unmapped(void) {
  int break_here = 1;
  (void)break_here;
}

static __attribute__((noinline)) void breakpoint(void) {
  int break_here = 1;
  (void)break_here;
}

static void map_page(size_t page_size, int value) {
  char* old = __atomic_load_n(&page, __ATOMIC_SEQ_CST);
  char* p = mmap(old, page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                 MAP_PRIVATE | MAP_ANONYMOUS | (old ? MAP_FIXED : 0), -1, 0);
  test_assert(p != MAP_FAILED);
  __atomic_store_n(&page, p, __ATOMIC_SEQ_CST);
  __atomic_store_n((int*)(p + BP_OFFSET), value, __ATOMIC_SEQ_CST);
}

int main(void) {
  size_t page_size = sysconf(_SC_PAGESIZE);

  map_page(page_size, 0x11223344);
  mapped();
  test_assert(0 == munmap(__atomic_load_n(&page, __ATOMIC_SEQ_CST), page_size));
  map_page(page_size, 0x55667788);
  remapped();
  test_assert(0 == munmap(__atomic_load_n(&page, __ATOMIC_SEQ_CST), page_size));
  unmapped();
  map_page(page_size, 0x0a0b0c0d);
  breakpoint();

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
