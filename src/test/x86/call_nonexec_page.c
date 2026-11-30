/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* Fetching an instruction from a mapped page without PROT_EXEC raises a
   SIGSEGV (SEGV_ACCERR) whose si_addr is the first byte fetched from that
   page. Exercise this for code that ran before its page lost PROT_EXEC
   (and runs again once the page is executable again), for a page that was
   never executable, for execution falling through from the end of an
   executable page into a non-executable one, and for an instruction
   straddling such a page boundary, which faults without executing any of
   that instruction. */

#if defined(__i386__)
#define REG_PC REG_EIP
#define REG_AX REG_EAX
#else
#define REG_PC REG_RIP
#define REG_AX REG_RAX
#endif

#define MOV_EAX_LEN 5

typedef int (*fn_type)(void);

static size_t page_size;
static sigjmp_buf jmpbuf;
static uint8_t* expected_pc;
static uint8_t* expected_addr;
static int check_ax;
static int expected_ax;
static int faults;

static void handler(int sig, siginfo_t* si, void* context) {
  ucontext_t* ctx = (ucontext_t*)context;
  test_assert(SIGSEGV == sig);
  test_assert(SEGV_ACCERR == si->si_code);
  test_assert(expected_addr == si->si_addr);
  test_assert(expected_pc == (uint8_t*)ctx->uc_mcontext.gregs[REG_PC]);
  if (check_ax) {
    test_assert(expected_ax == (int)ctx->uc_mcontext.gregs[REG_AX]);
  }
  ++faults;
  siglongjmp(jmpbuf, 1);
}

/* Emit "movl $value,%eax" at p */
static uint8_t* emit_mov_eax(uint8_t* p, int value) {
  p[0] = 0xb8;
  memcpy(p + 1, &value, sizeof(value));
  return p + MOV_EAX_LEN;
}

static void emit_ret(uint8_t* p) { p[0] = 0xc3; }

/* Call fn, which must fault at pc fetching from addr. If check, %eax must
   be ax at the fault. */
static void call_expecting_fault(uint8_t* fn, uint8_t* pc, uint8_t* addr,
                                 int check, int ax) {
  int old_faults = faults;
  expected_pc = pc;
  expected_addr = addr;
  check_ax = check;
  expected_ax = ax;
  if (!sigsetjmp(jmpbuf, 1)) {
    ((fn_type)fn)();
    test_assert(0 && "Should have faulted");
  }
  test_assert(old_faults + 1 == faults);
}

static const int nonexec_prots[] = { PROT_NONE, PROT_READ,
                                     PROT_READ | PROT_WRITE };
#define NUM_PROTS (int)(sizeof(nonexec_prots) / sizeof(nonexec_prots[0]))

static void protect(uint8_t* p, int prot) {
  test_assert(0 == mprotect(p, page_size, prot));
}

/* Code that has run is made non-executable and called, then made
   executable again with new code. */
static void run_code_made_nonexec(void) {
  uint8_t* code = mmap(NULL, page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int i;
  test_assert(code != MAP_FAILED);
  for (i = 0; i < 3 * NUM_PROTS; ++i) {
    emit_ret(emit_mov_eax(code, i));
    test_assert(i == ((fn_type)code)());
    protect(code, nonexec_prots[i % NUM_PROTS]);
    call_expecting_fault(code, code, code, 0, 0);
    protect(code, PROT_READ | PROT_WRITE | PROT_EXEC);
  }
  test_assert(0 == munmap(code, page_size));
}

/* Code in a heap buffer that was never executable is called. */
static void run_data(void) {
  uint8_t* data = malloc(16);
  int i;
  test_assert(data != NULL);
  for (i = 0; i < 3; ++i) {
    emit_ret(emit_mov_eax(data, i));
    call_expecting_fault(data, data, data, 0, 0);
  }
  free(data);
}

/* The last instruction of an executable page runs, then fetching the next
   instruction from the following, non-executable page faults. */
static void run_fall_through(void) {
  uint8_t* pages =
      mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  uint8_t* second = pages + page_size;
  uint8_t* fn = second - MOV_EAX_LEN;
  int i;
  test_assert(pages != MAP_FAILED);
  for (i = 0; i < 3 * NUM_PROTS; ++i) {
    int value = 0x1000 + i;
    emit_mov_eax(fn, value);
    emit_ret(second);
    test_assert(value == ((fn_type)fn)());
    protect(second, nonexec_prots[i % NUM_PROTS]);
    call_expecting_fault(fn, second, second, 1, value);
    protect(second, PROT_READ | PROT_WRITE | PROT_EXEC);
  }
  test_assert(0 == munmap(pages, 2 * page_size));
}

/* An instruction straddles the boundary between an executable page and the
   following, non-executable page. The instructions before it run, but none
   of it does. */
static void run_straddle(void) {
  uint8_t* pages =
      mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  uint8_t* second = pages + page_size;
  uint8_t* straddling = second - 2;
  uint8_t* fn = straddling - MOV_EAX_LEN;
  int i;
  test_assert(pages != MAP_FAILED);
  for (i = 0; i < 3 * NUM_PROTS; ++i) {
    int before = 0x2000 + i;
    int value = 0x3000 + i;
    emit_mov_eax(fn, before);
    emit_ret(emit_mov_eax(straddling, value));
    test_assert(value == ((fn_type)fn)());
    protect(second, nonexec_prots[i % NUM_PROTS]);
    call_expecting_fault(fn, straddling, second, 1, before);
    protect(second, PROT_READ | PROT_WRITE | PROT_EXEC);
  }
  test_assert(0 == munmap(pages, 2 * page_size));
}

int main(void) {
  struct sigaction act;

  page_size = sysconf(_SC_PAGESIZE);

  memset(&act, 0, sizeof(act));
  act.sa_sigaction = handler;
  act.sa_flags = SA_SIGINFO;
  sigemptyset(&act.sa_mask);
  test_assert(0 == sigaction(SIGSEGV, &act, NULL));

  run_code_made_nonexec();
  run_data();
  run_fall_through();
  run_straddle();

  atomic_printf("faults=%d\n", faults);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
