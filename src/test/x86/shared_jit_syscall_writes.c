/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* Syscalls write code in RWX MAP_SHARED memory that has run: read() into it
   (through libc, which may buffer it, and with a syscall instruction of our
   own, which is never buffered) and pwrite() into the file mapped there. The
   process that runs the code does it, and so does a fork child, which
   inherits the mapping. During replay rr writes the recorded data into the
   memory. */

/* The shared mapping has four pages, and a private page follows it. Code
   runs in the second page and at the end of the fourth. */
#define CODE_PAGE PAGE_SIZE
#define SHARED_SIZE (4 * PAGE_SIZE)

enum {
  READ_LIBC,
  READ_RAW,
  PWRITE,
  /* A read() into the end of the previous page and the code */
  READ_FROM_PREVIOUS_PAGE,
  /* A read() into the code and the start of the next page */
  READ_INTO_NEXT_PAGE,
  /* A read() into the code at the end of the shared mapping and the start of
     the private page */
  READ_INTO_PRIVATE_PAGE,
  NUM_KINDS
};

typedef int (*Func)(void);

static int data_fds[2];

/* The nop keeps rr from patching the syscall to go through the syscall
   buffer. */
static long raw_read(int fd, void* buf, size_t len) {
  long ret;
#if defined(__x86_64__)
  __asm__ __volatile__("syscall\n\tnop"
                       : "=a"(ret)
                       : "a"(SYS_read), "D"(fd), "S"(buf), "d"(len)
                       : "rcx", "r11", "memory");
#else
  __asm__ __volatile__("int $0x80\n\tnop"
                       : "=a"(ret)
                       : "a"(SYS_read), "b"(fd), "c"(buf), "d"(len)
                       : "memory");
#endif
  return ret;
}

/* Offset of the function each kind of write changes */
static size_t function_offset(int kind) {
  switch (kind) {
    case READ_FROM_PREVIOUS_PAGE:
      return CODE_PAGE;
    case READ_INTO_NEXT_PAGE:
      return CODE_PAGE + PAGE_SIZE - 6;
    case READ_INTO_PRIVATE_PAGE:
      return SHARED_SIZE - 6;
    default:
      return CODE_PAGE + 64 * (kind + 1);
  }
}

/* Write "mov $value,%eax; ret" to buf */
static void make_function(uint8_t* buf, uint32_t value) {
  buf[0] = 0xb8;
  memcpy(buf + 1, &value, 4);
  buf[5] = 0xc3;
}

static void read_from_pipe(uint8_t* p, const uint8_t* data, size_t len,
                           int raw) {
  test_assert((ssize_t)len == write(data_fds[1], data, len));
  if (raw) {
    test_assert((long)len == raw_read(data_fds[0], p, len));
  } else {
    test_assert((ssize_t)len == read(data_fds[0], p, len));
  }
}

/* Change the function that `kind` changes to return `value`. `memfd` is the
   file mapped at `mem`, or -1 if `mem` is anonymous. */
static void change(uint8_t* mem, int memfd, int kind, uint32_t value) {
  size_t offset = function_offset(kind);
  uint8_t data[16];
  memset(data, 0x5a, sizeof(data));
  switch (kind) {
    case READ_LIBC:
    case READ_RAW:
      read_from_pipe(mem + offset + 1, (uint8_t*)&value, 4, kind == READ_RAW);
      break;
    case PWRITE:
      if (memfd >= 0) {
        test_assert(4 == pwrite(memfd, &value, 4, offset + 1));
      } else {
        memcpy(mem + offset + 1, &value, 4);
      }
      break;
    case READ_FROM_PREVIOUS_PAGE:
      /* Three bytes of the previous page, the whole function, and two bytes
         after it */
      make_function(data + 3, value);
      read_from_pipe(mem + offset - 3, data, 11, 1);
      break;
    case READ_INTO_NEXT_PAGE:
    case READ_INTO_PRIVATE_PAGE:
      /* The function's immediate and ret, and three bytes of the page after
         it (the next shared page, or the private page) */
      make_function(data, value);
      read_from_pipe(mem + offset + 1, data + 1, 8, 1);
      break;
  }
}

static int call(uint8_t* mem, int kind) {
  return ((Func)(mem + function_offset(kind)))();
}

static void run_tests(uint8_t* mem, int memfd) {
  int kind, i;

  for (kind = 0; kind < NUM_KINDS; ++kind) {
    make_function(mem + function_offset(kind), 0);
  }
  for (kind = 0; kind < NUM_KINDS; ++kind) {
    test_assert(call(mem, kind) == 0);
  }

  /* The process that runs the code changes it. */
  for (i = 1; i <= 3; ++i) {
    for (kind = 0; kind < NUM_KINDS; ++kind) {
      uint32_t value = 1000 * kind + i;
      change(mem, memfd, kind, value);
      test_assert(call(mem, kind) == (int)value);
    }
  }

  /* A fork child changes it. The child runs the new code, except in the
     second round, and then the parent does. */
  for (i = 1; i <= 3; ++i) {
    for (kind = 0; kind < NUM_KINDS; ++kind) {
      uint32_t value = 10000 + 1000 * kind + i;
      int status;
      pid_t child = fork();
      test_assert(child >= 0);
      if (!child) {
        change(mem, memfd, kind, value);
        if (i != 2) {
          test_assert(call(mem, kind) == (int)value);
        }
        exit(0);
      }
      test_assert(child == waitpid(child, &status, 0));
      test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
      test_assert(call(mem, kind) == (int)value);
    }
  }
}

/* Map the shared memory, anonymous if `memfd` is -1, followed by a private
   page */
static uint8_t* map_memory(int memfd) {
  uint8_t* mem = (uint8_t*)mmap(NULL, SHARED_SIZE + PAGE_SIZE,
                                PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(mem != MAP_FAILED);
  test_assert(mem == mmap(mem, SHARED_SIZE,
                          PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_SHARED | MAP_FIXED |
                              (memfd < 0 ? MAP_ANONYMOUS : 0),
                          memfd, 0));
  return mem;
}

int main(void) {
  uint8_t* mem;
  int memfd;

  test_assert(0 == pipe(data_fds));

  mem = map_memory(-1);
  run_tests(mem, -1);

  memfd = syscall(RR_memfd_create, "shared_jit_syscall_writes", 0);
  if (memfd < 0 && errno == ENOSYS) {
    atomic_puts("memfd_create not supported");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  test_assert(memfd >= 0);
  test_assert(0 == ftruncate(memfd, SHARED_SIZE));
  mem = map_memory(memfd);
  run_tests(mem, memfd);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
