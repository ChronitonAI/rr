/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#define LIB "libm.so.6"

static double (*lib_func)(double);

static void library_loaded(void) {}

static void library_unloaded(void) {}

int main(void) {
  void* h;

  /* The debugger script expects |lib_func| to be described as a function
     of LIB exactly when LIB is loaded. */
  test_assert(!dlopen(LIB, RTLD_NOW | RTLD_NOLOAD));
  h = dlopen(LIB, RTLD_NOW);
  test_assert(h != NULL);
  lib_func = (double (*)(double))dlsym(h, "cos");
  test_assert(lib_func != NULL);
  library_loaded();

  test_assert(0 == dlclose(h));
  test_assert(!dlopen(LIB, RTLD_NOW | RTLD_NOLOAD));
  library_unloaded();

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
