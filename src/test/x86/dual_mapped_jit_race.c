/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* Code in a memfd mapped twice, read+write and read+exec. One thread runs a
   function through the read+exec view while another thread keeps rewriting
   its immediates through the read+write view, with no synchronization. What
   the first thread computes depends on where the scheduler switched threads,
   and the replay must reproduce it exactly. The race it tests only happens
   in some recordings. */

#define NUM_ADDS 40
#define LOOPS 50
#define CALLS 2000

typedef uint32_t (*Func)(void);

static uint8_t* rw;
static uint8_t* rx;
static int done;

static void* rewrite_thread(__attribute__((unused)) void* p) {
  uint32_t value = 1;
  while (!__atomic_load_n(&done, __ATOMIC_SEQ_CST)) {
    int i;
    for (i = 0; i < NUM_ADDS; ++i) {
      /* The immediate of the i'th add */
      memcpy(rw + 8 + 5 * i, &value, 4);
    }
    ++value;
  }
  return NULL;
}

int main(void) {
  uint8_t* p;
  uint32_t loops = LOOPS;
  /* From the end of the jnz back to the first add */
  int32_t jump_back = -(NUM_ADDS * 5 + 2 + 6);
  pthread_t thread;
  uint32_t sum = 0;
  int i;
  int fd = syscall(RR_memfd_create, "dual_mapped_jit_race", 0);
  if (fd < 0 && errno == ENOSYS) {
    atomic_puts("memfd_create not supported");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  test_assert(fd >= 0);
  test_assert(0 == ftruncate(fd, PAGE_SIZE));
  rw = (uint8_t*)mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED,
                      fd, 0);
  test_assert(rw != MAP_FAILED);
  rx = (uint8_t*)mmap(NULL, PAGE_SIZE, PROT_READ | PROT_EXEC, MAP_SHARED,
                      fd, 0);
  test_assert(rx != MAP_FAILED);

  /* mov $LOOPS,%ecx; xor %eax,%eax; 1: add $0,%eax (NUM_ADDS times);
     dec %ecx; jnz 1b; ret */
  p = rw;
  *p++ = 0xb9;
  memcpy(p, &loops, 4);
  p += 4;
  *p++ = 0x31;
  *p++ = 0xc0;
  /* The immediate of the i'th add is at rw + 8 + 5*i */
  for (i = 0; i < NUM_ADDS; ++i) {
    *p++ = 0x05;
    memset(p, 0, 4);
    p += 4;
  }
  *p++ = 0xff;
  *p++ = 0xc9;
  *p++ = 0x0f;
  *p++ = 0x85;
  memcpy(p, &jump_back, 4);
  p += 4;
  *p++ = 0xc3;

  test_assert(0 == pthread_create(&thread, NULL, rewrite_thread, NULL));
  for (i = 0; i < CALLS; ++i) {
    sum = sum * 31 + ((Func)rx)();
  }
  __atomic_store_n(&done, 1, __ATOMIC_SEQ_CST);
  test_assert(0 == pthread_join(thread, NULL));

  atomic_printf("sum=%u\n", sum);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
