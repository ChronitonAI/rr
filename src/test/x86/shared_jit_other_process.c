/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* The parent runs code in shared memory that another process changes. */

#define ROUNDS 20

enum {
  /* Store to an RWX MAP_SHARED|MAP_ANONYMOUS page inherited from the parent */
  STORE_SHARED_ANON,
  /* Store through the worker's own read+write mapping of the memfd, of which
     the parent has only a read+exec mapping */
  STORE_OWN_VIEW,
  /* read() into that mapping: the kernel writes the code */
  READ_INTO_OWN_VIEW,
  /* pwrite() into the memfd */
  PWRITE,
  EXIT_WORKER
};

struct Command {
  int kind;
  uint32_t value;
};

typedef int (*Func)(void);

/* RWX, MAP_SHARED|MAP_ANONYMOUS */
static uint8_t* anon;
/* The parent's read+exec view of the memfd */
static uint8_t* rx;
static int memfd;
static int cmd_fds[2];
static int ack_fds[2];

/* Offset of the function each kind of change applies to */
static size_t offset_of(int kind) { return 64 * kind; }

static void write_ret_imm(uint8_t* p, uint32_t value) {
  p[0] = 0xb8; /* mov $value,%eax */
  memcpy(p + 1, &value, 4);
  p[5] = 0xc3; /* ret */
}

static void worker(void) {
  uint8_t* view = (uint8_t*)mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE,
                                 MAP_SHARED, memfd, 0);
  int data_fds[2];
  test_assert(view != MAP_FAILED);
  test_assert(0 == pipe(data_fds));
  while (1) {
    struct Command c;
    char ack = 'A';
    test_assert(sizeof(c) == read(cmd_fds[0], &c, sizeof(c)));
    switch (c.kind) {
      case STORE_SHARED_ANON:
        memcpy(anon + offset_of(c.kind) + 1, &c.value, 4);
        break;
      case STORE_OWN_VIEW:
        memcpy(view + offset_of(c.kind) + 1, &c.value, 4);
        break;
      case READ_INTO_OWN_VIEW:
        test_assert(4 == write(data_fds[1], &c.value, 4));
        test_assert(4 == read(data_fds[0], view + offset_of(c.kind) + 1, 4));
        break;
      case PWRITE:
        test_assert(4 == pwrite(memfd, &c.value, 4, offset_of(c.kind) + 1));
        break;
      case EXIT_WORKER:
        return;
    }
    test_assert(1 == write(ack_fds[1], &ack, 1));
  }
}

static void send_command(int kind, uint32_t value) {
  struct Command c = { kind, value };
  char ack;
  test_assert(sizeof(c) == write(cmd_fds[1], &c, sizeof(c)));
  if (kind != EXIT_WORKER) {
    test_assert(1 == read(ack_fds[0], &ack, 1));
  }
}

static void run_changes(int first_kind, int last_kind) {
  int i, kind;
  for (i = 1; i <= ROUNDS; ++i) {
    for (kind = first_kind; kind <= last_kind; ++kind) {
      uint8_t* code = kind == STORE_SHARED_ANON ? anon : rx;
      uint32_t value = 1000 * kind + i;
      send_command(kind, value);
      test_assert(((Func)(code + offset_of(kind)))() == (int)value);
    }
  }
}

/* Fork a worker process. If `grandchild`, the worker is a grandchild: the
   child forks it and waits for it. */
static pid_t start_worker(int grandchild) {
  pid_t child = fork();
  test_assert(child >= 0);
  if (!child) {
    if (grandchild) {
      int status;
      pid_t grandchild_pid = fork();
      test_assert(grandchild_pid >= 0);
      if (!grandchild_pid) {
        worker();
        exit(0);
      }
      test_assert(grandchild_pid == waitpid(grandchild_pid, &status, 0));
      test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
      exit(0);
    }
    worker();
    exit(0);
  }
  return child;
}

static void stop_worker(pid_t child) {
  int status;
  send_command(EXIT_WORKER, 0);
  test_assert(child == waitpid(child, &status, 0));
  test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void) {
  pid_t child;
  uint8_t* rw;
  int kind;

  memfd = syscall(RR_memfd_create, "shared_jit_other_process", 0);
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

  /* Write the initial code through a temporary read+write view of the memfd,
     so that the parent has no writable mapping of it afterwards. */
  rw = (uint8_t*)mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED,
                      memfd, 0);
  test_assert(rw != MAP_FAILED);
  for (kind = STORE_SHARED_ANON; kind < EXIT_WORKER; ++kind) {
    write_ret_imm((kind == STORE_SHARED_ANON ? anon : rw) + offset_of(kind), 0);
  }
  test_assert(0 == munmap(rw, PAGE_SIZE));
  for (kind = STORE_SHARED_ANON; kind < EXIT_WORKER; ++kind) {
    uint8_t* code = kind == STORE_SHARED_ANON ? anon : rx;
    test_assert(((Func)(code + offset_of(kind)))() == 0);
  }

  test_assert(0 == pipe(cmd_fds));
  test_assert(0 == pipe(ack_fds));

  child = start_worker(0);
  run_changes(STORE_SHARED_ANON, PWRITE);
  stop_worker(child);

  child = start_worker(1);
  run_changes(STORE_SHARED_ANON, READ_INTO_OWN_VIEW);
  stop_worker(child);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
