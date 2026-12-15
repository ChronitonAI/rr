/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

static char* page;
static size_t page_size;

static void breakpoint(void) {
  int break_here = 1;
  (void)break_here;
}

/* The functions below run only when called from the debugger. */
void stop_in_call(void) { atomic_puts("stop_in_call done"); }

void print_in_call(void) { atomic_puts("print_in_call done"); }

void unmap_page(void) { test_assert(0 == munmap(page, page_size)); }

int main(void) {
  page_size = sysconf(_SC_PAGESIZE);
  page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
              MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  test_assert(page != MAP_FAILED);

  breakpoint();

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
