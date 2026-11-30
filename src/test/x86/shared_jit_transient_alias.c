/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* The parent runs code from its only mapping of some shared memory. A child
   changes the code through its copy of that mapping, or through a new
   mapping of the memory, and exits, all before the parent runs again: the
   parent is blocked in clone(CLONE_VFORK) without CLONE_VM until the child
   exits. When the parent runs the code again, no other mapping of it exists
   any more. */

#define ROUNDS 20

enum {
  /* The child stores to its copy of the parent's RWX MAP_SHARED|MAP_ANONYMOUS
     page */
  STORE_INHERITED,
  /* The child read()s into that page: the kernel writes the code */
  READ_INHERITED,
  /* The child makes its copy of the parent's read+exec mapping of a memfd
     writable and stores to it */
  MPROTECT_INHERITED,
  /* The child maps the memfd read+write and stores to it */
  STORE_NEW_MAPPING,
  /* The child maps the memfd read+write and changes nothing */
  NOTHING,
  NUM_KINDS
};

typedef int (*Func)(void);

static int memfd;
/* RWX, MAP_SHARED|MAP_ANONYMOUS */
static uint8_t* anon;
/* Read+exec, MAP_SHARED, of memfd */
static uint8_t* rx;

static uint8_t* code_of(int kind) {
  return (kind <= READ_INHERITED ? anon : rx) + 64 * kind;
}

static void change_code(int kind, uint32_t value) {
  uint8_t* imm = code_of(kind) + 1;
  uint8_t* view;
  int fds[2];
  switch (kind) {
    case STORE_INHERITED:
      memcpy(imm, &value, 4);
      break;
    case READ_INHERITED:
      test_assert(0 == pipe(fds));
      test_assert(4 == write(fds[1], &value, 4));
      test_assert(4 == read(fds[0], imm, 4));
      break;
    case MPROTECT_INHERITED:
      test_assert(0 == mprotect(rx, PAGE_SIZE, PROT_READ | PROT_WRITE));
      memcpy(imm, &value, 4);
      break;
    case STORE_NEW_MAPPING:
    case NOTHING:
      view = (uint8_t*)mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE,
                            MAP_SHARED, memfd, 0);
      test_assert(view != MAP_FAILED);
      if (kind == STORE_NEW_MAPPING) {
        memcpy(view + (imm - rx), &value, 4);
      }
      test_assert(0 == munmap(view, PAGE_SIZE));
      break;
  }
}

int main(void) {
  uint8_t code[6] = { 0xb8, 0, 0, 0, 0, /* mov $0,%eax */
                      0xc3 };           /* ret */
  uint32_t expected[NUM_KINDS] = { 0 };
  int i, kind;

  memfd = syscall(RR_memfd_create, "shared_jit_transient_alias", 0);
  if (memfd < 0 && errno == ENOSYS) {
    atomic_puts("memfd_create not supported");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  test_assert(memfd >= 0);
  test_assert(0 == ftruncate(memfd, PAGE_SIZE));
  anon = (uint8_t*)mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  test_assert(anon != MAP_FAILED);
  rx = (uint8_t*)mmap(NULL, PAGE_SIZE, PROT_READ | PROT_EXEC, MAP_SHARED,
                      memfd, 0);
  test_assert(rx != MAP_FAILED);
  for (kind = 0; kind < NUM_KINDS; ++kind) {
    uint8_t* p = code_of(kind);
    if (p >= anon && p < anon + PAGE_SIZE) {
      memcpy(p, code, sizeof(code));
    } else {
      test_assert(sizeof(code) == pwrite(memfd, code, sizeof(code), p - rx));
    }
  }

  for (i = 1; i <= ROUNDS; ++i) {
    for (kind = 0; kind < NUM_KINDS; ++kind) {
      uint32_t value = 1000 * kind + i;
      pid_t child;
      int status;
      test_assert(((Func)code_of(kind))() == (int)expected[kind]);
      child = syscall(SYS_clone, CLONE_VFORK | SIGCHLD, 0, 0, 0, 0);
      if (!child) {
        change_code(kind, value);
        _exit(0);
      }
      test_assert(child > 0);
      test_assert(child == waitpid(child, &status, 0));
      test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
      if (kind != NOTHING) {
        expected[kind] = value;
      }
      test_assert(((Func)code_of(kind))() == (int)expected[kind]);
    }
  }

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
