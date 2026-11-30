/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* Code that has run in RWX memory is grown, shrunk and moved with mremap and
   then runs, and is rewritten, at its new address. Only some pages of each
   region contain code. */

typedef int (*Func)(void);

static size_t page_size;

static void emit(char* p, int v) {
#if defined(__i386__) || defined(__x86_64__)
  p[0] = 0xb8; // mov $v,%eax
  memcpy(p + 1, &v, 4);
  p[5] = 0xc3; // ret
#elif defined(__aarch64__)
  uint32_t insns[2] = { 0x52800000 | ((uint32_t)v << 5), // mov w0,#v
                        0xd65f03c0 };                     // ret
  memcpy(p, insns, sizeof(insns));
  __builtin___clear_cache(p, p + sizeof(insns));
#else
#error Unsupported architecture
#endif
}

static int run(char* p) { return ((Func)p)(); }

static void emit_and_run(char* p, int v) {
  emit(p, v);
  test_assert(run(p) == v);
}

static char* page(char* p, int n) { return p + n * page_size; }

int main(void) {
  char* base;
  char* p;
  char* q;
  char* r;
  char* s;
  char* t;
  int fd;

  page_size = sysconf(_SC_PAGESIZE);
  /* Reserve address space for the regions and their mremap destinations. */
  base = mmap(NULL, 128 * page_size, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE,
              -1, 0);
  test_assert(base != MAP_FAILED);

  /* Two pages, code in the second, with room to grow to eight pages. */
  p = mmap(base, 2 * page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
           MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED, -1, 0);
  if (p == MAP_FAILED && errno == EPERM) {
    atomic_puts("WX memory not supported?");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  test_assert(p == base);
  test_assert(0 == munmap(page(p, 2), 6 * page_size));
  memset(p, 0x5a, page_size);
  emit_and_run(page(p, 1), 1);

  /* Grow in place. */
  test_assert(p == mremap(p, 2 * page_size, 4 * page_size, 0));
  test_assert(run(page(p, 1)) == 1);
  test_assert(p[0] == 0x5a);
  emit_and_run(page(p, 3), 2);
  emit_and_run(page(p, 1), 3);

  /* Shrink in place, dropping the code in page 3. */
  test_assert(p == mremap(p, 4 * page_size, 2 * page_size, 0));
  test_assert(run(page(p, 1)) == 3);

  /* Grow in place while the region is not writable. Page 3 has new code at
     the address of the code dropped above. */
  test_assert(0 == mprotect(p, 2 * page_size, PROT_READ | PROT_EXEC));
  test_assert(run(page(p, 1)) == 3);
  test_assert(p == mremap(p, 2 * page_size, 8 * page_size, 0));
  test_assert(run(page(p, 1)) == 3);
  test_assert(0 == mprotect(p, 8 * page_size,
                            PROT_READ | PROT_WRITE | PROT_EXEC));
  emit_and_run(page(p, 3), 4);
  emit_and_run(page(p, 1), 5);

  /* Grow; the PROT_NONE reservation after the region makes it move to an
     address the kernel chooses. The moved code in page 1 is rewritten
     before it runs again. */
  q = mremap(p, 8 * page_size, 16 * page_size, MREMAP_MAYMOVE);
  test_assert(q != MAP_FAILED && q != p);
  test_assert(run(page(q, 3)) == 4);
  test_assert(q[0] == 0x5a);
  emit_and_run(page(q, 1), 6);
  emit_and_run(page(q, 12), 7);
  memset(page(q, 8), 0x6b, page_size);
  /* New code at the old address. */
  test_assert(p == mmap(p, 2 * page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED, -1, 0));
  emit_and_run(page(p, 1), 8);

  /* Grow and move to an address we choose. */
  r = mremap(q, 16 * page_size, 24 * page_size,
             MREMAP_MAYMOVE | MREMAP_FIXED, page(base, 32));
  test_assert(r == page(base, 32));
  test_assert(run(page(r, 1)) == 6);
  test_assert(r[8 * page_size] == 0x6b);
  r[8 * page_size] = 0x6c;
  emit_and_run(page(r, 12), 9);
  emit_and_run(page(r, 20), 10);

  /* Shrink and move to an address we choose. */
  s = mremap(r, 24 * page_size, 14 * page_size,
             MREMAP_MAYMOVE | MREMAP_FIXED, page(base, 64));
  test_assert(s == page(base, 64));
  test_assert(run(page(s, 12)) == 9);
  test_assert(s[8 * page_size] == 0x6c);
  emit_and_run(page(s, 1), 11);
  emit_and_run(page(s, 13), 12);

  /* Move without resizing. */
  t = mremap(s, 14 * page_size, 14 * page_size,
             MREMAP_MAYMOVE | MREMAP_FIXED, page(base, 80));
  test_assert(t == page(base, 80));
  test_assert(run(page(t, 13)) == 12);
  test_assert(t[8 * page_size] == 0x6c);
  emit_and_run(page(t, 1), 13);
  emit_and_run(page(t, 12), 14);

  /* Move the pages and leave the old range mapped (and empty). */
  s = mremap(t, 14 * page_size, 14 * page_size,
             MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP, page(base, 96));
  if (s == MAP_FAILED && errno == EINVAL) {
    atomic_puts("MREMAP_DONTUNMAP not supported");
  } else {
    test_assert(s == page(base, 96));
    test_assert(run(page(s, 12)) == 14);
    test_assert(s[8 * page_size] == 0x6c);
    emit_and_run(page(s, 1), 15);
    test_assert(t[page_size] == 0);
    emit_and_run(page(t, 1), 16);
  }

  /* Map the pages of a shared mapping a second time (old_size 0). */
  fd = syscall(RR_memfd_create, "mremap_jit", 0);
  if (fd < 0 && errno == ENOSYS) {
    atomic_puts("memfd_create not supported");
  } else {
    test_assert(fd >= 0);
    test_assert(0 == ftruncate(fd, 2 * page_size));
    p = mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
             MAP_SHARED, fd, 0);
    test_assert(p != MAP_FAILED);
    emit_and_run(p, 17);
    q = mremap(p, 0, 2 * page_size, MREMAP_MAYMOVE);
    test_assert(q != MAP_FAILED && q != p);
    test_assert(run(q) == 17);
    test_assert(run(p) == 17);
    emit_and_run(page(q, 1), 18);
    emit_and_run(q, 19);
    test_assert(p[1] == 19);
  }

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
