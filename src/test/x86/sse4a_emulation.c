/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* This test generates code that uses AMD's SSE4a instructions (EXTRQ, INSERTQ,
 * MOVNTSS and MOVNTSD) if CPUID says the CPU has SSE4a, and otherwise
 * instructions of the same lengths with the same effects: MOVSS and MOVSD
 * instead of the stores, and instead of EXTRQ and INSERTQ, a MOVQ that loads
 * the expected result or moves a whole quadword. The .run file replays the
 * recording with remix, telling it that the recording's CPU had SSE4a and to
 * emulate it, so the replay runs SSE4a code where the recording may have run
 * the other code. The emulation must leave exactly the same state.
 * Nothing that depends on the choice may reach a register at a system call
 * or the output.
 */

#if defined(__x86_64__)

#include <cpuid.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

static size_t page_size;
static int has_sse4a;
static int has_avx;
static uint8_t* code;
static uint8_t* code_end;
static uint8_t* data;
static uint8_t* unmapped;
static uint8_t* low_page;
#define LOW_PAGE ((uint8_t*)0x20000)

/* The last fault, and where the fault handler resumes execution */
static volatile int fault_sig;
static void* volatile fault_addr;
static volatile uintptr_t fault_ip;
static volatile uintptr_t resume_ip;

static void handle_fault(int sig, siginfo_t* si, void* context) {
  ucontext_t* ctx = context;
  fault_sig = sig;
  fault_addr = si->si_addr;
  fault_ip = ctx->uc_mcontext.gregs[REG_RIP];
  test_assert(resume_ip != 0);
  ctx->uc_mcontext.gregs[REG_RIP] = resume_ip;
}

static uint8_t* put(uint8_t* p, const uint8_t* bytes, int n) {
  int i;
  for (i = 0; i < n; ++i) {
    p[i] = bytes[i];
  }
  return p + n;
}

/* Appends the |n| bytes of |sse4a| if the CPU has SSE4a, otherwise those of
 * |other|. No branch depends on the choice. */
static uint8_t* put_choice(uint8_t* p, const uint8_t* sse4a,
                           const uint8_t* other, int n) {
  const uint8_t* choices[2] = { other, sse4a };
  return put(p, choices[has_sse4a], n);
}

/* Reserves 64 bytes for a new function. */
static uint8_t* new_function(void) {
  uint8_t* p = code_end;
  code_end += 64;
  return p;
}

/* Zeroes the registers that may depend on has_sse4a after code generation. */
static __attribute__((naked, noinline)) void clear_registers(void) {
  __asm__ __volatile__("xor %eax, %eax\n\t"
                       "xor %ecx, %ecx\n\t"
                       "xor %edx, %edx\n\t"
                       "xor %esi, %esi\n\t"
                       "xor %edi, %edi\n\t"
                       "xor %r8d, %r8d\n\t"
                       "xor %r9d, %r9d\n\t"
                       "xor %r10d, %r10d\n\t"
                       "xor %r11d, %r11d\n\t"
                       "pxor %xmm0, %xmm0\n\t"
                       "pxor %xmm1, %xmm1\n\t"
                       "pxor %xmm2, %xmm2\n\t"
                       "pxor %xmm3, %xmm3\n\t"
                       "pxor %xmm4, %xmm4\n\t"
                       "pxor %xmm5, %xmm5\n\t"
                       "pxor %xmm6, %xmm6\n\t"
                       "pxor %xmm7, %xmm7\n\t"
                       "ret");
}

/* Calls |fn| with RSI, RDI, RDX, R8 and R11 set (avoiding the red zone). */
static uint64_t call_function(uint8_t* fn, uint64_t rsi, uint64_t rdi,
                              uint64_t rdx, uint64_t r8, uint64_t r11) {
  register uint64_t r8_reg __asm__("r8") = r8;
  register uint64_t r11_reg __asm__("r11") = r11;
  uint64_t rax;
  __asm__ __volatile__("sub $128, %%rsp\n\t"
                       "call *%[fn]\n\t"
                       "add $128, %%rsp"
                       : "=a"(rax), "+S"(rsi), "+D"(rdi), "+d"(rdx),
                         "+r"(r8_reg), "+r"(r11_reg)
                       : [fn] "r"(fn)
                       : "rcx", "r9", "r10", "xmm0", "xmm1", "xmm2", "xmm3",
                         "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9",
                         "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
                         "memory", "cc");
  return rax;
}

/* ---- EXTRQ and INSERTQ ---- */

enum { EXTRQ_IMM, EXTRQ_REG, INSERTQ_IMM, INSERTQ_REG };

/* Each field has 6 bits. A length of 0 means 64. Bits of a field extending
 * past bit 63 are dropped. This follows the AMD64 APM one bit at a time. */
static uint64_t model_extrq(uint64_t x, unsigned length, unsigned index) {
  unsigned n = length & 63;
  unsigned i = index & 63;
  unsigned k;
  uint64_t r = 0;
  if (n == 0) {
    n = 64;
  }
  for (k = 0; k < n && i + k < 64; ++k) {
    r |= ((x >> (i + k)) & 1) << k;
  }
  return r;
}

static uint64_t model_insertq(uint64_t x, uint64_t y, unsigned length,
                              unsigned index) {
  unsigned n = length & 63;
  unsigned i = index & 63;
  unsigned k;
  if (n == 0) {
    n = 64;
  }
  for (k = 0; k < n && i + k < 64; ++k) {
    uint64_t bit = (uint64_t)1 << (i + k);
    x = (x & ~bit) | (((y >> k) & 1) << (i + k));
  }
  return x;
}

struct test_case {
  int kind;
  int dst_reg;
  int src_reg;
  int rex_w;
  uint8_t length;
  uint8_t index;
  /* Registers in, as YMM registers */
  uint64_t dst[4];
  uint64_t src[4];
  /* Destination bits 63:0 out */
  uint64_t expected;
  uint8_t* fn;
};

/* What the generated function reads (RSI points here) and writes */
struct regs_io {
  uint64_t dst[4];
  uint64_t src[4];
  uint64_t dst_out[4];
  uint64_t src_out[4];
};

#define MAX_CASES 400
static struct test_case cases[MAX_CASES];
static int num_cases;

static uint64_t case_expected(const struct test_case* c) {
  const uint64_t* src = c->src_reg == c->dst_reg ? c->dst : c->src;
  switch (c->kind) {
    case EXTRQ_IMM:
      return model_extrq(c->dst[0], c->length, c->index);
    case EXTRQ_REG:
      return model_extrq(c->dst[0], src[0] & 0xff, (src[0] >> 8) & 0xff);
    case INSERTQ_IMM:
      return model_insertq(c->dst[0], src[0], c->length, c->index);
    default:
      return model_insertq(c->dst[0], src[0], src[1] & 0xff,
                           (src[1] >> 8) & 0xff);
  }
}

static const uint64_t Y[4] = { 0x1111111111111111ULL, 0x2222222222222222ULL,
                               0x3333333333333333ULL, 0x4444444444444444ULL };

static void set_ymm(uint64_t* r, uint64_t lo, uint64_t hi, int k) {
  r[0] = lo;
  r[1] = hi;
  r[2] = Y[k % 4] ^ ((uint64_t)k << 8);
  r[3] = Y[(k + 1) % 4] ^ ((uint64_t)k << 16);
}

static struct test_case* add_case(int kind, int dst_reg, int src_reg,
                                  uint8_t length, uint8_t index) {
  struct test_case* c;
  test_assert(num_cases < MAX_CASES);
  c = &cases[num_cases++];
  memset(c, 0, sizeof(*c));
  c->kind = kind;
  c->dst_reg = dst_reg;
  c->src_reg = src_reg;
  c->length = length;
  c->index = index;
  return c;
}

static const uint64_t A = 0x0123456789ABCDEFULL;
static const uint64_t B = 0xFEDCBA9876543210ULL;
static const uint64_t C = 0x8000000000000001ULL;
static const uint64_t D = 0xA5A5A5A55A5A5A5AULL;

/* Immediate forms: kind, destination, source, length, index, REX.W */
static const struct {
  int kind, dst_reg, src_reg;
  uint8_t length, index;
  int rex_w;
} imm_forms[] = {
  { EXTRQ_IMM, 0, 0, 8, 16, 0 },       { EXTRQ_IMM, 0, 0, 16, 8, 0 },
  { EXTRQ_IMM, 8, 8, 16, 8, 0 },       { EXTRQ_IMM, 3, 3, 0, 0, 0 },
  { EXTRQ_IMM, 5, 5, 19, 7, 0 },       { EXTRQ_IMM, 8, 8, 63, 1, 0 },
  { EXTRQ_IMM, 15, 15, 1, 63, 0 },     { EXTRQ_IMM, 9, 9, 0, 8, 0 },
  { EXTRQ_IMM, 12, 12, 40, 40, 0 },    { EXTRQ_IMM, 2, 2, 0xc8, 0x50, 0 },
  { EXTRQ_IMM, 6, 6, 0x20, 0x10, 1 },  { INSERTQ_IMM, 1, 2, 16, 8, 0 },
  { INSERTQ_IMM, 2, 1, 16, 8, 0 },     { INSERTQ_IMM, 0, 1, 16, 16, 0 },
  { INSERTQ_IMM, 0, 1, 16, 8, 0 },     { INSERTQ_IMM, 8, 15, 16, 8, 0 },
  { INSERTQ_IMM, 1, 1, 8, 32, 0 },     { INSERTQ_IMM, 0, 3, 0, 0, 0 },
  { INSERTQ_IMM, 9, 0, 1, 63, 0 },     { INSERTQ_IMM, 8, 0, 48, 48, 0 },
  { INSERTQ_IMM, 10, 11, 0, 8, 0 },    { INSERTQ_IMM, 1, 2, 0xd0, 0x48, 0 },
};

/* Register forms: kind, destination, source */
static const struct {
  int kind, dst_reg, src_reg;
} reg_forms[] = {
  { EXTRQ_REG, 1, 2 },    { EXTRQ_REG, 2, 1 },    { EXTRQ_REG, 1, 1 },
  { EXTRQ_REG, 0, 1 },    { EXTRQ_REG, 8, 15 },   { EXTRQ_REG, 15, 8 },
  { EXTRQ_REG, 9, 9 },    { INSERTQ_REG, 1, 2 },  { INSERTQ_REG, 2, 1 },
  { INSERTQ_REG, 1, 1 },  { INSERTQ_REG, 0, 1 },  { INSERTQ_REG, 8, 15 },
  { INSERTQ_REG, 14, 0 }, { INSERTQ_REG, 12, 12 },
};

/* Controls for the register forms: lengths and indexes at and across the
 * limits, length 0, fields past bit 63, and set bits that must be ignored */
static const struct {
  unsigned length, index;
  uint64_t junk;
} controls[] = {
  { 16, 8, 0 },     { 0, 0, 0 },       { 1, 0, 0 },
  { 63, 1, 0 },     { 1, 63, 0 },      { 12, 20, 0 },
  { 32, 32, 0 },    { 0, 8, 0 },       { 40, 40, 0 },
  { 63, 63, 0 },    { 8, 60, 0 },      { 0xc5, 0x47, 0 },
  { 0x3f, 0x80, 0 }, { 24, 16, 0xDEADBEEF00000000ULL },
  { 0, 0, 0xFFFFFFFFFFFF0000ULL },
};

/* Results measured on an AMD Zen 4 CPU: destination
 * 0xFEDCBA9876543210 and source 0x8765432101234567, with the register forms'
 * control bytes having bits 7:6 set */
static const struct {
  uint8_t length, index;
  uint64_t result;
} measured_extrq[] = {
  { 0, 0, 0xFEDCBA9876543210ULL },  { 1, 0, 0x0 },
  { 1, 1, 0x0 },                    { 1, 8, 0x0 },
  { 1, 32, 0x0 },                   { 1, 63, 0x1 },
  { 8, 0, 0x10 },                   { 8, 1, 0x8 },
  { 8, 8, 0x32 },                   { 8, 32, 0x98 },
  { 16, 0, 0x3210 },                { 16, 1, 0x1908 },
  { 16, 8, 0x5432 },                { 16, 32, 0xBA98 },
  { 32, 0, 0x76543210 },            { 32, 1, 0x3B2A1908 },
  { 32, 8, 0x98765432 },            { 32, 32, 0xFEDCBA98 },
  { 63, 0, 0x7EDCBA9876543210ULL }, { 63, 1, 0x7F6E5D4C3B2A1908ULL },
};

static const struct {
  uint8_t length, index;
  uint64_t result;
} measured_insertq[] = {
  { 0, 0, 0x8765432101234567ULL },  { 1, 0, 0xFEDCBA9876543211ULL },
  { 1, 1, 0xFEDCBA9876543212ULL },  { 1, 8, 0xFEDCBA9876543310ULL },
  { 1, 32, 0xFEDCBA9976543210ULL }, { 1, 63, 0xFEDCBA9876543210ULL },
  { 8, 0, 0xFEDCBA9876543267ULL },  { 8, 1, 0xFEDCBA98765432CEULL },
  { 8, 8, 0xFEDCBA9876546710ULL },  { 8, 32, 0xFEDCBA6776543210ULL },
  { 16, 0, 0xFEDCBA9876544567ULL }, { 16, 1, 0xFEDCBA9876548ACEULL },
  { 16, 8, 0xFEDCBA9876456710ULL }, { 16, 32, 0xFEDC456776543210ULL },
  { 32, 0, 0xFEDCBA9801234567ULL }, { 32, 1, 0xFEDCBA9802468ACEULL },
  { 32, 8, 0xFEDCBA0123456710ULL }, { 32, 32, 0x0123456776543210ULL },
  { 63, 0, 0x8765432101234567ULL }, { 63, 1, 0x0ECA864202468ACEULL },
};

static const uint64_t measured_dst[4] = {
  0xFEDCBA9876543210ULL, 0x9988776655443322ULL, 0x1234432112344321ULL,
  0xABCDEFABCDEFABCDULL
};
static const uint64_t measured_src[4] = {
  0x8765432101234567ULL, 0xAABBCCDDEEFF0011ULL, 0x5678876556788765ULL,
  0x13579BDF13579BDFULL
};

static void add_measured_case(int kind, int dst_reg, int src_reg,
                              uint8_t length, uint8_t index, uint64_t result) {
  struct test_case* c = add_case(kind, dst_reg, src_reg, length, index);
  uint64_t control =
      (uint64_t)(length | 0xc0) | ((uint64_t)(index | 0xc0) << 8);
  memcpy(c->dst, measured_dst, sizeof(c->dst));
  memcpy(c->src, measured_src, sizeof(c->src));
  if (kind == EXTRQ_REG) {
    c->src[0] = control;
  } else if (kind == INSERTQ_REG) {
    c->src[1] = control;
  }
  /* Check the model against the hardware */
  test_assert(case_expected(c) == result);
}

static void add_cases(void) {
  size_t i, j;
  int k = 0;
  for (i = 0; i < ALEN(imm_forms); ++i) {
    for (j = 0; j < 2; ++j) {
      struct test_case* c =
          add_case(imm_forms[i].kind, imm_forms[i].dst_reg,
                   imm_forms[i].src_reg, imm_forms[i].length,
                   imm_forms[i].index);
      c->rex_w = imm_forms[i].rex_w;
      ++k;
      set_ymm(c->dst, j ? D : A, 0x5555AAAA5555AAAAULL, k);
      set_ymm(c->src, B ^ k, 0x6666999966669999ULL, k + 7);
    }
  }
  for (i = 0; i < ALEN(reg_forms); ++i) {
    for (j = 0; j < ALEN(controls); ++j) {
      int kind = reg_forms[i].kind;
      struct test_case* c =
          add_case(kind, reg_forms[i].dst_reg, reg_forms[i].src_reg, 0, 0);
      uint64_t control = controls[j].length | (controls[j].index << 8) |
                         controls[j].junk;
      ++k;
      if (c->dst_reg == c->src_reg) {
        /* The control is in the destination register itself */
        if (kind == EXTRQ_REG) {
          set_ymm(c->dst, (A & ~0xFFFFULL) | control, 0x7777888877778888ULL,
                  k);
        } else {
          set_ymm(c->dst, B ^ ((uint64_t)k << 32), control, k);
        }
      } else if (kind == EXTRQ_REG) {
        set_ymm(c->dst, A ^ ((uint64_t)k << 40), 0x7777888877778888ULL, k);
        set_ymm(c->src, control, C, k + 3);
      } else {
        set_ymm(c->dst, A ^ ((uint64_t)k << 40), 0x7777888877778888ULL, k);
        set_ymm(c->src, D ^ k, control, k + 3);
      }
    }
  }
  for (i = 0; i < ALEN(measured_extrq); ++i) {
    add_measured_case(EXTRQ_REG, 0, 1, measured_extrq[i].length,
                      measured_extrq[i].index, measured_extrq[i].result);
    add_measured_case(EXTRQ_REG, 8, 15, measured_extrq[i].length,
                      measured_extrq[i].index, measured_extrq[i].result);
    add_measured_case(INSERTQ_REG, 0, 1, measured_insertq[i].length,
                      measured_insertq[i].index, measured_insertq[i].result);
    add_measured_case(INSERTQ_REG, 8, 15, measured_insertq[i].length,
                      measured_insertq[i].index, measured_insertq[i].result);
  }
  add_measured_case(EXTRQ_IMM, 0, 0, 16, 8, 0x5432);
  add_measured_case(EXTRQ_IMM, 8, 8, 16, 8, 0x5432);
  add_measured_case(INSERTQ_IMM, 0, 1, 16, 8, 0xFEDCBA9876456710ULL);
  add_measured_case(INSERTQ_IMM, 8, 15, 16, 8, 0xFEDCBA9876456710ULL);
  for (i = 0; i < (size_t)num_cases; ++i) {
    cases[i].expected = case_expected(&cases[i]);
  }
}

/* movdqu/vmovdqu between XMM/YMM |reg| and |disp|(%rsi) */
static uint8_t* put_vector_move(uint8_t* p, int store, int reg, int disp) {
  if (has_avx) {
    *p++ = 0xc5;
    *p++ = reg < 8 ? 0xfe : 0x7e;
  } else {
    *p++ = 0xf3;
    if (reg >= 8) {
      *p++ = 0x44;
    }
    *p++ = 0x0f;
  }
  *p++ = store ? 0x7f : 0x6f;
  *p++ = 0x46 | ((reg & 7) << 3);
  *p++ = disp;
  return p;
}

/* The case's instruction, or a MOVQ of the same length loading the expected
 * result from (%rdi): [cs cs] movq (%rdi), %xmmN */
static uint8_t* put_case_instruction(uint8_t* p, const struct test_case* c) {
  uint8_t sse4a[8];
  uint8_t other[8];
  int n = 0;
  int m = 0;
  int d = c->dst_reg;
  int s = c->src_reg;
  int has_imm = c->kind == EXTRQ_IMM || c->kind == INSERTQ_IMM;
  uint8_t rex;
  sse4a[n++] = (c->kind == EXTRQ_IMM || c->kind == EXTRQ_REG) ? 0x66 : 0xf2;
  if (c->kind == EXTRQ_IMM) {
    /* 66 0F 78 /0 ib ib, the register in ModRM.rm */
    rex = 0x40 | (c->rex_w ? 8 : 0) | (d >= 8 ? 1 : 0);
  } else {
    rex = 0x40 | (d >= 8 ? 4 : 0) | (s >= 8 ? 1 : 0);
  }
  if (rex != 0x40) {
    sse4a[n++] = rex;
  }
  sse4a[n++] = 0x0f;
  sse4a[n++] = has_imm ? 0x78 : 0x79;
  if (c->kind == EXTRQ_IMM) {
    sse4a[n++] = 0xc0 | (d & 7);
  } else {
    sse4a[n++] = 0xc0 | ((d & 7) << 3) | (s & 7);
  }
  if (has_imm) {
    sse4a[n++] = c->length;
    sse4a[n++] = c->index;
    other[m++] = 0x2e;
    other[m++] = 0x2e;
  }
  other[m++] = 0xf3;
  if (rex != 0x40) {
    other[m++] = 0x40 | (d >= 8 ? 4 : 0);
  }
  other[m++] = 0x0f;
  other[m++] = 0x7e;
  other[m++] = ((d & 7) << 3) | 7;
  test_assert(n == m);
  return put_choice(p, sse4a, other, n);
}

static void generate_case(struct test_case* c) {
  uint8_t* p = c->fn = new_function();
  p = put_vector_move(p, 0, c->dst_reg, 0);
  if (c->src_reg != c->dst_reg) {
    p = put_vector_move(p, 0, c->src_reg, 32);
  }
  p = put_case_instruction(p, c);
  p = put_vector_move(p, 1, c->dst_reg, 64);
  if (c->src_reg != c->dst_reg) {
    p = put_vector_move(p, 1, c->src_reg, 96);
  }
  if (has_avx) {
    /* vzeroupper */
    static const uint8_t vzeroupper[] = { 0xc5, 0xf8, 0x77 };
    p = put(p, vzeroupper, sizeof(vzeroupper));
  }
  *p = 0xc3;
}

static void run_cases(void) {
  int i, q;
  int words = has_avx ? 4 : 2;
  uint64_t sum = 0;
  for (i = 0; i < num_cases; ++i) {
    struct test_case* c = &cases[i];
    struct regs_io io;
    memset(&io, 0, sizeof(io));
    memcpy(io.dst, c->dst, sizeof(io.dst));
    memcpy(io.src, c->src, sizeof(io.src));
    call_function(c->fn, (uintptr_t)&io, (uintptr_t)&c->expected, 0, 0, 0);
    /* Bits 127:64 of the destination are zeroed and YMM bits 255:128 are
     * unchanged */
    test_assert(io.dst_out[0] == c->expected);
    test_assert(io.dst_out[1] == 0);
    for (q = 2; q < words; ++q) {
      test_assert(io.dst_out[q] == c->dst[q]);
    }
    if (c->src_reg != c->dst_reg) {
      for (q = 0; q < words; ++q) {
        test_assert(io.src_out[q] == c->src[q]);
      }
    }
    sum = sum * 31 + io.dst_out[0];
  }
  atomic_printf("%d EXTRQ/INSERTQ cases, checksum %llx\n", num_cases,
                (unsigned long long)sum);
}

/* ---- MOVNTSS and MOVNTSD ---- */

struct store {
  uint8_t* fn;
  uint8_t* insn;
  int len;
};

static struct store st_ss, st_sd, st_index, st_scratch, st_rip, st_fs, st_gs,
    st_a32, st_a32_wrap, st_next, st_bad_extrq;
static uint8_t* fn_one;

/* The store's function loads its register from (%rsi) and stores it with the
 * |n|-byte |sse4a| store, or the |other| store */
static void generate_store(struct store* st, const char* load,
                           const char* sse4a, const char* other, int n) {
  uint8_t* p = st->fn = new_function();
  p = put(p, (const uint8_t*)load, strlen(load));
  st->insn = p;
  st->len = n;
  p = put_choice(p, (const uint8_t*)sse4a, (const uint8_t*)other, n);
  *p = 0xc3;
}

#define LOAD_XMM0 "\xf3\x0f\x7e\x06"     /* movq (%rsi), %xmm0 */
#define LOAD_XMM8 "\xf3\x44\x0f\x7e\x06" /* movq (%rsi), %xmm8 */
#define LOAD_XMM9 "\xf3\x44\x0f\x7e\x0e" /* movq (%rsi), %xmm9 */

static void generate_stores(void) {
  int64_t disp;
  uint8_t* p;
  /* movntss/movss %xmm0, (%rdi) */
  generate_store(&st_ss, LOAD_XMM0, "\xf3\x0f\x2b\x07",
                 "\xf3\x0f\x11\x07", 4);
  /* movntsd/movsd %xmm0, (%rdi) */
  generate_store(&st_sd, LOAD_XMM0, "\xf2\x0f\x2b\x07",
                 "\xf2\x0f\x11\x07", 4);
  /* movntsd %xmm8, 0x10(%rdi,%rdx,8) */
  generate_store(&st_index, LOAD_XMM8,
                 "\xf2\x44\x0f\x2b\x44\xd7\x10",
                 "\xf2\x44\x0f\x11\x44\xd7\x10", 7);
  /* movntsd %xmm9, (%r8,%r11,2) */
  generate_store(&st_scratch, LOAD_XMM9,
                 "\xf2\x47\x0f\x2b\x0c\x58", "\xf2\x47\x0f\x11\x0c\x58", 6);
  /* movntsd %xmm0, data+0x100(%rip) */
  generate_store(&st_rip, LOAD_XMM0, "\xf2\x0f\x2b\x05\0\0\0\0",
                 "\xf2\x0f\x11\x05\0\0\0\0", 8);
  disp = (data + 0x100) - (st_rip.insn + st_rip.len);
  test_assert(disp == (int32_t)disp);
  memcpy(st_rip.insn + 4, &disp, 4);
  /* movntsd %xmm0, %fs:(%rdi) and %gs:(%rdi) */
  generate_store(&st_fs, LOAD_XMM0, "\x64\xf2\x0f\x2b\x07",
                 "\x64\xf2\x0f\x11\x07", 5);
  generate_store(&st_gs, LOAD_XMM0, "\x65\xf2\x0f\x2b\x07",
                 "\x65\xf2\x0f\x11\x07", 5);
  /* 32-bit addresses: movntss %xmm0, (%edi);
   * movntsd %xmm0, 0x20050(%edi) */
  generate_store(&st_a32, LOAD_XMM0, "\x67\xf3\x0f\x2b\x07",
                 "\x67\xf3\x0f\x11\x07", 5);
  generate_store(&st_a32_wrap, LOAD_XMM0,
                 "\x67\xf2\x0f\x2b\x87\x50\x00\x02\x00",
                 "\x67\xf2\x0f\x11\x87\x50\x00\x02\x00", 9);
  /* 66 0F 78 with ModRM.reg 1 is not EXTRQ: it raises SIGILL */
  generate_store(&st_bad_extrq, LOAD_XMM0,
                 "\x66\x0f\x78\xc8\x10\x08", "\x66\x0f\x78\xc8\x10\x08", 6);
  /* A function that a store overwrites: mov $1, %eax; ret */
  fn_one = new_function();
  put(fn_one, (const uint8_t*)"\xb8\x01\x00\x00\x00\xc3\x90\x90", 8);
  /* A store over the instruction after it: movntsd %xmm0, 0(%rip);
   * mov $1, %eax; ret */
  generate_store(&st_next, LOAD_XMM0, "\xf2\x0f\x2b\x05\0\0\0\0",
                 "\xf2\x0f\x11\x05\0\0\0\0", 8);
  p = st_next.insn + st_next.len;
  put(p, (const uint8_t*)"\xb8\x01\x00\x00\x00\xc3\x90\x90", 8);
}

static uint64_t run_store(const struct store* st, uint64_t value, uint64_t rdi,
                          uint64_t rdx, uint64_t r8, uint64_t r11) {
  uint64_t rax;
  fault_sig = 0;
  resume_ip = (uintptr_t)st->insn + st->len;
  rax = call_function(st->fn, (uintptr_t)&value, rdi, rdx, r8, r11);
  resume_ip = 0;
  return rax;
}

/* Runs a store that must fault at |addr| without writing anything */
static void run_faulting_store(const struct store* st, uint8_t* addr,
                               uint8_t* fault_at) {
  run_store(st, 0x1122334455667788ULL, (uintptr_t)addr, 0, 0, 0);
  test_assert(fault_sig == SIGSEGV);
  test_assert(fault_ip == (uintptr_t)st->insn);
  test_assert(fault_addr == fault_at);
}

static uint64_t read_u64(const uint8_t* p) {
  uint64_t v;
  memcpy(&v, p, sizeof(v));
  return v;
}

static __thread uint64_t tls_var[2];

static void run_stores(void) {
  uint64_t fs_base;
  uint64_t v = 0x1122334455667788ULL;
  uint64_t code_value = 0x9090c300000002b8ULL; /* mov $2, %eax; ret */
  int r1, r2, r3;

  run_store(&st_ss, v, (uintptr_t)(data + 0x10), 0, 0, 0);
  run_store(&st_sd, v, (uintptr_t)(data + 0x20), 0, 0, 0);
  run_store(&st_index, v, (uintptr_t)(data + 0x200), 2, 0, 0);
  run_store(&st_scratch, v, 0, 0, (uintptr_t)(data + 0x300), 8);
  run_store(&st_rip, v, 0, 0, 0, 0);
  __asm__ __volatile__("mov %%fs:0, %0" : "=r"(fs_base));
  run_store(&st_fs, v, (uintptr_t)&tls_var[1] - fs_base, 0, 0, 0);
  test_assert(0 == syscall(SYS_arch_prctl, ARCH_SET_GS,
                           (uintptr_t)(data + 0x400)));
  run_store(&st_gs, v, 0x30, 0, 0, 0);
  test_assert(read_u64(data + 0x10) == 0x55667788);
  test_assert(read_u64(data + 0x20) == v);
  test_assert(read_u64(data + 0x220) == v);
  test_assert(read_u64(data + 0x310) == v);
  test_assert(read_u64(data + 0x100) == v);
  test_assert(tls_var[1] == v);
  test_assert(read_u64(data + 0x430) == v);

  /* Unaligned, across two writable pages */
  run_store(&st_sd, v, (uintptr_t)(data + page_size - 3), 0, 0, 0);
  test_assert(read_u64(data + page_size - 3) == v);

  if (low_page) {
    /* The upper halves of the address registers are ignored, and the
     * effective address wraps at 4 GiB */
    run_store(&st_a32, v, 0xabcd000000020010ULL, 0, 0, 0);
    run_store(&st_a32_wrap, v, 0xabcd0000fffffff0ULL, 0, 0, 0);
    test_assert(read_u64(low_page + 0x10) == 0x55667788);
    test_assert(read_u64(low_page + 0x40) == v);
  }

  /* Overwrite translated code, and the instruction after the store */
  r1 = ((int (*)(void))fn_one)();
  run_store(&st_sd, code_value, (uintptr_t)fn_one, 0, 0, 0);
  r2 = ((int (*)(void))fn_one)();
  r3 = run_store(&st_next, code_value, 0, 0, 0, 0);
  test_assert(r1 == 1 && r2 == 2 && r3 == 2);

  /* Faults: an unmapped page; a read-only page; across a page boundary into
   * and out of a read-only page */
  run_faulting_store(&st_ss, unmapped + 8, unmapped + 8);
  run_faulting_store(&st_sd, data + 2 * page_size + 16,
                     data + 2 * page_size + 16);
  memset(data + 2 * page_size - 8, 0x5a, 8);
  run_faulting_store(&st_sd, data + 2 * page_size - 4, data + 2 * page_size);
  test_assert(read_u64(data + 2 * page_size - 8) == 0x5a5a5a5a5a5a5a5aULL);
  memset(data + 3 * page_size, 0x5a, 8);
  run_faulting_store(&st_sd, data + 3 * page_size - 4,
                     data + 3 * page_size - 4);
  test_assert(read_u64(data + 3 * page_size) == 0x5a5a5a5a5a5a5a5aULL);

  /* An encoding that isn't EXTRQ */
  run_store(&st_bad_extrq, v, 0, 0, 0, 0);
  test_assert(fault_sig == SIGILL);
  test_assert(fault_ip == (uintptr_t)st_bad_extrq.insn);

  atomic_puts("MOVNTSS/MOVNTSD stores OK");
}

/* ---- A loop, interrupted by signals and context switches ---- */

static uint8_t* fn_loop;

/* The loop (RDI: output, RCX: iterations; XMM1, XMM3: initial values with
 * bits 127:64 0; XMM2 = 0; XMM4: the step). EXTRQ and INSERTQ move whole
 * quadwords here, like MOVQ:
 *   insertq $0, $0, %xmm1, %xmm0
 *   movntsd %xmm0, (%rdi)
 *   extrq $0, $0, %xmm0
 *   movntss %xmm0, 8(%rdi)
 *   extrq %xmm2, %xmm0
 *   insertq %xmm3, %xmm0
 *   paddq %xmm4, %xmm1
 *   paddq %xmm4, %xmm3
 *   inc %rax
 *   dec %rcx
 *   jnz <start>
 *   ret
 */
static void generate_loop(void) {
  uint8_t* p = fn_loop = new_function();
  uint8_t* top = p;
  p = put_choice(p, (const uint8_t*)"\xf2\x0f\x78\xc1\x00\x00",
                 (const uint8_t*)"\x2e\x2e\xf3\x0f\x7e\xc1", 6);
  p = put_choice(p, (const uint8_t*)"\xf2\x0f\x2b\x07",
                 (const uint8_t*)"\xf2\x0f\x11\x07", 4);
  p = put_choice(p, (const uint8_t*)"\x66\x0f\x78\xc0\x00\x00",
                 (const uint8_t*)"\x2e\x2e\xf3\x0f\x7e\xc0", 6);
  p = put_choice(p, (const uint8_t*)"\xf3\x0f\x2b\x47\x08",
                 (const uint8_t*)"\xf3\x0f\x11\x47\x08", 5);
  p = put_choice(p, (const uint8_t*)"\x66\x0f\x79\xc2",
                 (const uint8_t*)"\xf3\x0f\x7e\xc0", 4);
  p = put_choice(p, (const uint8_t*)"\xf2\x0f\x79\xc3",
                 (const uint8_t*)"\xf3\x0f\x7e\xc3", 4);
  p = put(p, (const uint8_t*)"\x66\x0f\xd4\xcc\x66\x0f\xd4\xdc"
                             "\x48\xff\xc0\x48\xff\xc9",
          14);
  *p++ = 0x75;
  *p = (uint8_t)(top - (p + 1));
  ++p;
  *p = 0xc3;
}

struct loop {
  long iterations;
  long count;
  uint64_t out[2];
  uint64_t xmm0[2];
};

static void run_loop(struct loop* l) {
  static const uint64_t init[6] = { 0x0123456789abcdefULL, 0, 0x1111, 0,
                                    0x3, 0 };
  long iterations = l->iterations;
  long count;
  uint64_t xmm0[2];
  __asm__ __volatile__("movdqu 0(%[init]), %%xmm1\n\t"
                       "pxor %%xmm2, %%xmm2\n\t"
                       "movdqu 16(%[init]), %%xmm4\n\t"
                       "movdqu 32(%[init]), %%xmm3\n\t"
                       "xor %%eax, %%eax\n\t"
                       "sub $128, %%rsp\n\t"
                       "call *%[fn]\n\t"
                       "add $128, %%rsp\n\t"
                       "movdqu %%xmm0, %[xmm0]"
                       : "=&a"(count), "+c"(iterations), [xmm0] "=m"(xmm0)
                       : [init] "r"(init), "D"(l->out), [fn] "r"(fn_loop)
                       : "rdx", "rsi", "r8", "r9", "r10", "r11", "xmm0",
                         "xmm1", "xmm2", "xmm3", "xmm4", "memory", "cc");
  l->count = count;
  l->xmm0[0] = xmm0[0];
  l->xmm0[1] = xmm0[1];
}

static void* loop_thread(void* arg) {
  run_loop(arg);
  return NULL;
}

static void handle_sigprof(__attribute__((unused)) int sig) {}

static void run_loops(void) {
  struct sigaction sa;
  struct itimerval timer = { { 0, 200 }, { 0, 200 } };
  struct itimerval no_timer = { { 0, 0 }, { 0, 0 } };
  static struct loop loops[2];
  pthread_t thread;
  int i;

  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = handle_sigprof;
  sa.sa_flags = SA_RESTART;
  test_assert(0 == sigaction(SIGPROF, &sa, NULL));
  test_assert(0 == setitimer(ITIMER_PROF, &timer, NULL));
  loops[0].iterations = 1000000;
  loops[1].iterations = 500000;
  test_assert(0 == pthread_create(&thread, NULL, loop_thread, &loops[1]));
  run_loop(&loops[0]);
  test_assert(0 == pthread_join(thread, NULL));
  test_assert(0 == setitimer(ITIMER_PROF, &no_timer, NULL));
  for (i = 0; i < 2; ++i) {
    struct loop* l = &loops[i];
    uint64_t last =
        0x0123456789abcdefULL + 0x1111 * (uint64_t)(l->iterations - 1);
    test_assert(l->count == l->iterations);
    test_assert(l->out[0] == last);
    test_assert(l->out[1] == (last & 0xffffffff));
    test_assert(l->xmm0[0] == 0x3 + 0x1111 * (uint64_t)(l->iterations - 1));
    test_assert(l->xmm0[1] == 0);
    atomic_printf("loop %d: %ld iterations, %llx %llx\n", i, l->count,
                  (unsigned long long)l->out[0],
                  (unsigned long long)l->out[1]);
  }
}

/* ---- Code generation ---- */

static __attribute__((noinline)) void generate_code(void) {
  unsigned int a, b, c, d;
  int i;
  test_assert(__get_cpuid(0x80000001, &a, &b, &c, &d));
  has_sse4a = (c >> 6) & 1;
  for (i = 0; i < num_cases; ++i) {
    generate_case(&cases[i]);
  }
  generate_stores();
  generate_loop();
  test_assert(code_end <= code + 64 * page_size);
  has_sse4a = 0;
}

int main(void) {
  unsigned int a, b, c, d;
  struct sigaction sa;

  page_size = sysconf(_SC_PAGESIZE);
  if (__get_cpuid(1, &a, &b, &c, &d) && (c & (1 << 27)) && (c & (1 << 28))) {
    uint32_t lo, hi;
    __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    has_avx = (lo & 6) == 6;
  }

  /* One mapping, so that code can address data RIP-relative */
  code = mmap(NULL, 72 * page_size, PROT_READ | PROT_WRITE,
              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(code != MAP_FAILED);
  test_assert(0 == mprotect(code, 64 * page_size,
                            PROT_READ | PROT_WRITE | PROT_EXEC));
  memset(code, 0xcc, 64 * page_size);
  code_end = code;
  data = code + 64 * page_size;
  test_assert(0 == mprotect(data + 2 * page_size, page_size, PROT_READ));
  unmapped = mmap(NULL, page_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS,
                  -1, 0);
  test_assert(unmapped != MAP_FAILED);
  test_assert(0 == munmap(unmapped, page_size));
  low_page = mmap(LOW_PAGE, page_size, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (low_page != LOW_PAGE) {
    if (low_page != MAP_FAILED) {
      munmap(low_page, page_size);
    }
    low_page = NULL;
  }

  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = handle_fault;
  sa.sa_flags = SA_SIGINFO;
  test_assert(0 == sigaction(SIGSEGV, &sa, NULL));
  test_assert(0 == sigaction(SIGILL, &sa, NULL));

  add_cases();
  generate_code();
  clear_registers();

  run_cases();
  run_stores();
  run_loops();

  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#else

int main(void) {
  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#endif
