/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* A JIT that keeps its code in a memfd mapped twice: read+write, where it
   writes the code, and read+exec, where it runs it. The code changes without
   any store to the addresses it runs at. */

#define NUM_PAGES 2
#define ROUNDS 50

#ifdef __x86_64__
#define SP "rsp"
#else
#define SP "esp"
#endif

typedef int (*Func)(void);

static uint8_t* rw;
static uint8_t* rx;

static void write_ret_imm(uint8_t* p, uint32_t value) {
  p[0] = 0xb8; /* mov $value,%eax */
  memcpy(p + 1, &value, 4);
  p[5] = 0xc3; /* ret */
}

static void set_imm(uint8_t* p, uint32_t value) { memcpy(p, &value, 4); }

static int call_with_carry(Func f, int carry) {
  int result;
  /* Step over the x86-64 red zone, which the call would clobber. */
  if (carry) {
    __asm__ __volatile__("lea -128(%%" SP "),%%" SP "\n\t"
                         "stc\n\t"
                         "call *%1\n\t"
                         "lea 128(%%" SP "),%%" SP "\n\t"
                         : "=a"(result)
                         : "r"(f)
                         : "cc", "memory");
  } else {
    __asm__ __volatile__("lea -128(%%" SP "),%%" SP "\n\t"
                         "clc\n\t"
                         "call *%1\n\t"
                         "lea 128(%%" SP "),%%" SP "\n\t"
                         : "=a"(result)
                         : "r"(f)
                         : "cc", "memory");
  }
  return result;
}

static int call_store_ecx_edx(Func f, uint32_t value, uint8_t* target) {
  int result;
  __asm__ __volatile__("lea -128(%%" SP "),%%" SP "\n\t"
                       "call *%1\n\t"
                       "lea 128(%%" SP "),%%" SP "\n\t"
                       : "=a"(result)
                       : "r"(f), "c"(value), "d"(target)
                       : "cc", "memory");
  return result;
}

/* Function returning an immediate, changed through the read+write view. */
static void test_ret_imm(void) {
  int i;
  write_ret_imm(rw, 0);
  for (i = 0; i < ROUNDS; ++i) {
    set_imm(rw + 1, i);
    test_assert(((Func)rx)() == i);
  }
}

/* A loop adding an immediate, so the loop body is run many times between
   changes. */
static void test_loop(void) {
  static const uint8_t code[] = {
    0xb9, 100, 0, 0, 0,    /* mov $100,%ecx */
    0x31, 0xc0,            /* xor %eax,%eax */
    0x05, 0, 0, 0, 0,      /* 1: add $imm,%eax */
    0xff, 0xc9,            /* dec %ecx */
    0x75, 0xf7,            /* jnz 1b */
    0xc3                   /* ret */
  };
  uint8_t* p = rw + 64;
  int i;
  memcpy(p, code, sizeof(code));
  for (i = 0; i < ROUNDS; ++i) {
    set_imm(p + 8, i);
    test_assert(((Func)(rx + 64))() == 100 * i);
  }
}

/* Code that reads the flags its caller set: the arithmetic flags are live
   where it starts. */
static void test_flags_live(void) {
  static const uint8_t code[] = {
    0xb8, 0, 0, 0, 0,      /* mov $imm,%eax */
    0x83, 0xd0, 0x00,      /* adc $0,%eax */
    0xc3                   /* ret */
  };
  uint8_t* p = rw + 128;
  int i;
  memcpy(p, code, sizeof(code));
  for (i = 0; i < ROUNDS; ++i) {
    set_imm(p + 1, 1000 * i);
    test_assert(call_with_carry((Func)(rx + 128), i & 1) == 1000 * i + (i & 1));
  }
}

/* Code that stores, through the read+write view, into the instruction that
   follows it. */
static void test_store_to_own_code(void) {
  static const uint8_t code[] = {
    0x89, 0x4a, 0x01,      /* mov %ecx,1(%edx) */
    0xeb, 0x00,            /* jmp 1f */
    0xb8, 0, 0, 0, 0,      /* 1: mov $0,%eax */
    0xc3                   /* ret */
  };
  uint8_t* p = rw + 192;
  int i;
  memcpy(p, code, sizeof(code));
  for (i = 1; i <= ROUNDS; ++i) {
    test_assert(call_store_ecx_edx((Func)(rx + 192), 7 * i, p + 5) == 7 * i);
  }
}

/* Code across the page boundary, changed in the second page, and a short
   function in the last bytes of the mapping. */
static void test_page_ends(void) {
  uint8_t* cross = rw + PAGE_SIZE - 2;
  uint8_t* last = rw + NUM_PAGES * PAGE_SIZE - 6;
  int i;
  cross[0] = 0x90; /* nop */
  cross[1] = 0x90; /* nop */
  write_ret_imm(cross + 2, 0);
  write_ret_imm(last, 0);
  for (i = 0; i < ROUNDS; ++i) {
    set_imm(cross + 3, 3 * i);
    set_imm(last + 1, 5 * i);
    test_assert(((Func)(rx + PAGE_SIZE - 2))() == 3 * i);
    test_assert(((Func)(rx + NUM_PAGES * PAGE_SIZE - 6))() == 5 * i);
  }
}

/* A read+write view mapped for each change and unmapped again. */
static void test_transient_view(int fd) {
  int i;
  for (i = 0; i < ROUNDS; ++i) {
    uint8_t* w = (uint8_t*)mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE,
                                MAP_SHARED, fd, 0);
    test_assert(w != MAP_FAILED);
    write_ret_imm(w + 256, 11 * i);
    test_assert(0 == munmap(w, PAGE_SIZE));
    test_assert(((Func)(rx + 256))() == 11 * i);
  }
}

/* The read+write view made read-only and writable again around each
   change. */
static void test_mprotect_view(void) {
  int i;
  write_ret_imm(rw + 320, 0);
  for (i = 0; i < ROUNDS; ++i) {
    test_assert(0 == mprotect(rw, PAGE_SIZE, PROT_READ | PROT_WRITE));
    set_imm(rw + 321, 13 * i);
    test_assert(0 == mprotect(rw, PAGE_SIZE, PROT_READ));
    test_assert(((Func)(rx + 320))() == 13 * i);
  }
  test_assert(0 == mprotect(rw, PAGE_SIZE, PROT_READ | PROT_WRITE));
}

/* The new code written by the kernel: read() from a pipe into the read+write
   view. */
static void test_read_into_view(void) {
  int fds[2];
  int i;
  test_assert(0 == pipe(fds));
  write_ret_imm(rw + 384, 0);
  for (i = 0; i < ROUNDS; ++i) {
    uint32_t value = 17 * i;
    test_assert(4 == write(fds[1], &value, 4));
    test_assert(4 == read(fds[0], rw + 385, 4));
    test_assert(((Func)(rx + 384))() == 17 * i);
  }
  close(fds[0]);
  close(fds[1]);
}

/* The new code written to the file: pwrite() into the memfd. */
static void test_pwrite(int fd) {
  int i;
  write_ret_imm(rw + 448, 0);
  for (i = 0; i < ROUNDS; ++i) {
    uint32_t value = 19 * i;
    test_assert(4 == pwrite(fd, &value, 4, 449));
    test_assert(((Func)(rx + 448))() == 19 * i);
  }
}

int main(void) {
  int fd = syscall(RR_memfd_create, "dual_mapped_jit", 0);
  if (fd < 0 && errno == ENOSYS) {
    atomic_puts("memfd_create not supported");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  test_assert(fd >= 0);
  test_assert(0 == ftruncate(fd, NUM_PAGES * PAGE_SIZE));
  rw = (uint8_t*)mmap(NULL, NUM_PAGES * PAGE_SIZE, PROT_READ | PROT_WRITE,
                      MAP_SHARED, fd, 0);
  test_assert(rw != MAP_FAILED);
  rx = (uint8_t*)mmap(NULL, NUM_PAGES * PAGE_SIZE, PROT_READ | PROT_EXEC,
                      MAP_SHARED, fd, 0);
  test_assert(rx != MAP_FAILED);

  test_ret_imm();
  test_loop();
  test_flags_live();
  test_store_to_own_code();
  test_page_ends();
  test_transient_view(fd);
  test_mprotect_view();
  test_read_into_view();
  test_pwrite(fd);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
