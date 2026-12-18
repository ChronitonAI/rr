/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "PatchStubElf.h"

#include <elf.h>
#include <string.h>

#include <algorithm>
#include <string>

#include "AddressSpace.h"
#include "Task.h"
#include "core.h"
#include "log.h"
#include "preload/preload_interface.h"

using namespace std;

namespace rr {

#include "AssemblyTemplates.generated"

namespace {

// The DWARF call frame instructions and expression operations used below.
enum : uint8_t {
  DW_CFA_advance_loc = 0x40,
  DW_CFA_offset = 0x80,
  DW_CFA_nop = 0x00,
  DW_CFA_advance_loc1 = 0x02,
  DW_CFA_advance_loc2 = 0x03,
  DW_CFA_same_value = 0x08,
  DW_CFA_def_cfa = 0x0c,
  DW_CFA_def_cfa_expression = 0x0f,
  DW_CFA_expression = 0x10,
  DW_CFA_val_expression = 0x16,

  DW_OP_deref = 0x06,
  DW_OP_constu = 0x10,
  DW_OP_and = 0x1a,
  DW_OP_plus_uconst = 0x23,
  DW_OP_breg0 = 0x70,
  DW_OP_deref_size = 0x94,
};

void push_uleb(vector<uint8_t>& v, uint64_t x) {
  do {
    uint8_t b = x & 0x7f;
    x >>= 7;
    v.push_back(x ? (b | 0x80) : b);
  } while (x);
}

void push_sleb(vector<uint8_t>& v, int64_t x) {
  while (true) {
    uint8_t b = x & 0x7f;
    x >>= 7;
    if ((x == 0 && !(b & 0x40)) || (x == -1 && (b & 0x40))) {
      v.push_back(b);
      return;
    }
    v.push_back(b | 0x80);
  }
}

template <typename T> void push_bytes(vector<uint8_t>& v, T x) {
  const uint8_t* p = reinterpret_cast<const uint8_t*>(&x);
  v.insert(v.end(), p, p + sizeof(x));
}

/**
 * A DWARF expression.
 */
struct Expr {
  Expr& constu(uint64_t x) {
    ops.push_back(DW_OP_constu);
    push_uleb(ops, x);
    return *this;
  }
  Expr& breg(uint8_t reg, int64_t offset) {
    DEBUG_ASSERT(reg < 32);
    ops.push_back(DW_OP_breg0 + reg);
    push_sleb(ops, offset);
    return *this;
  }
  Expr& deref() {
    ops.push_back(DW_OP_deref);
    return *this;
  }
  Expr& deref_size(uint8_t size) {
    ops.push_back(DW_OP_deref_size);
    ops.push_back(size);
    return *this;
  }
  Expr& plus_uconst(uint64_t x) {
    if (x) {
      ops.push_back(DW_OP_plus_uconst);
      push_uleb(ops, x);
    }
    return *this;
  }
  Expr& op(uint8_t o) {
    ops.push_back(o);
    return *this;
  }
  vector<uint8_t> ops;
};

/**
 * Builds the call frame instructions of a CIE or FDE. Locations are offsets
 * from the start of the FDE's address range; the code alignment factor is 1.
 */
class CfiProgram {
public:
  /** The rules that follow apply from |offset| on. */
  void advance_to(uint32_t offset) {
    DEBUG_ASSERT(offset >= loc);
    uint32_t delta = offset - loc;
    if (delta == 0) {
      return;
    }
    if (delta < 0x40) {
      insns.push_back(DW_CFA_advance_loc | delta);
    } else if (delta < 0x100) {
      insns.push_back(DW_CFA_advance_loc1);
      insns.push_back(delta);
    } else {
      DEBUG_ASSERT(delta < 0x10000);
      insns.push_back(DW_CFA_advance_loc2);
      push_bytes(insns, (uint16_t)delta);
    }
    loc = offset;
  }
  void def_cfa(uint8_t reg, uint64_t offset) {
    vector<uint8_t> rule = { DW_CFA_def_cfa, reg };
    push_uleb(rule, offset);
    set_cfa(rule);
  }
  void def_cfa_expression(const Expr& e) {
    vector<uint8_t> rule = { DW_CFA_def_cfa_expression };
    push_uleb(rule, e.ops.size());
    rule.insert(rule.end(), e.ops.begin(), e.ops.end());
    set_cfa(rule);
  }
  /** The register's value is the value of the expression. */
  void val_expression(uint8_t reg, const Expr& e) {
    expression_rule(DW_CFA_val_expression, reg, e);
  }
  /** The register is saved at the address the expression computes. */
  void expression(uint8_t reg, const Expr& e) {
    expression_rule(DW_CFA_expression, reg, e);
  }
  /** The register is saved at CFA + factored_offset * data alignment. */
  void offset(uint8_t reg, uint64_t factored_offset) {
    DEBUG_ASSERT(reg < 64);
    insns.push_back(DW_CFA_offset | reg);
    push_uleb(insns, factored_offset);
  }
  void same_value(uint8_t reg) {
    insns.push_back(DW_CFA_same_value);
    push_uleb(insns, reg);
  }

  vector<uint8_t> insns;

private:
  void set_cfa(const vector<uint8_t>& rule) {
    if (rule != cfa) {
      insns.insert(insns.end(), rule.begin(), rule.end());
      cfa = rule;
    }
  }
  void expression_rule(uint8_t insn, uint8_t reg, const Expr& e) {
    insns.push_back(insn);
    push_uleb(insns, reg);
    push_uleb(insns, e.ops.size());
    insns.insert(insns.end(), e.ops.begin(), e.ops.end());
  }

  uint32_t loc = 0;
  vector<uint8_t> cfa;
};

/**
 * Where the application's stack pointer at the patch site is, in an x86
 * extended jump patch.
 */
enum X86AppSp {
  // In the stack pointer register.
  APP_SP_IN_SP,
  // In stub_scratch_1, while the stack pointer is changed.
  APP_SP_AT_SCRATCH,
  // At the top of the stack, where the extended jump patch pushed it.
  APP_SP_AT_SP,
};

struct X86Row {
  uint32_t offset;
  X86AppSp app_sp;
  // Whether the flags have been changed, the application's flags being in
  // saved_flags (bottom 16 bits only).
  bool flags_changed;
};

/**
 * The stack manipulation of X86SyscallStubExtendedJump and
 * X86TrapInstructionStubExtendedJump, up to the push of the application's
 * stack pointer (see assembly_templates.py). Each row applies from its
 * offset to the next row's.
 */
const X86Row x86_stack_setup[] = {
  // movl %esp,(stub_scratch_1); mov $saved_flags+2,%esp
  { 0, APP_SP_IN_SP, false },
  // pushfw; movl (stub_scratch_1),%esp
  { 11, APP_SP_AT_SCRATCH, false },
  // incl (alt_stack_nesting_level)
  { 19, APP_SP_IN_SP, false },
  // cmpl 1,(alt_stack_nesting_level); jne;
  // movl (syscallbuf_stub_alt_stack),%esp
  { 25, APP_SP_IN_SP, true },
  // pushl (stub_scratch_1), on the alternate stack or not
  { 41, APP_SP_AT_SCRATCH, true },
};
// The offset after 'pushl (stub_scratch_1)'.
const uint32_t x86_push_end = 47;
static_assert(X86SyscallStubExtendedJump::trampoline_relative_addr_end - 5 ==
                  x86_push_end,
              "X86SyscallStubExtendedJump layout changed");
static_assert(X86TrapInstructionStubExtendedJump::fake_syscall_no_end - 5 ==
                  x86_push_end,
              "X86TrapInstructionStubExtendedJump layout changed");

/**
 * The same for X64SyscallStubExtendedJump and
 * X64TrapInstructionStubExtendedJump.
 */
const X86Row x64_stack_setup[] = {
  // movq %rsp,(stub_scratch_1); mov $saved_flags+2,%esp
  { 0, APP_SP_IN_SP, false },
  // pushfw; movq (stub_scratch_1),%rsp
  { 13, APP_SP_AT_SCRATCH, false },
  // incl (alt_stack_nesting_level)
  { 23, APP_SP_IN_SP, false },
  // cmpl 1,(alt_stack_nesting_level); jne;
  // movq (syscallbuf_stub_alt_stack),%rsp
  { 30, APP_SP_IN_SP, true },
  // jmp after_adjust, on the alternate stack
  { 48, APP_SP_AT_SCRATCH, true },
  // subq $256,%rsp
  { 50, APP_SP_IN_SP, true },
  // pushq (stub_scratch_1), on the alternate stack or 256 bytes below
  { 57, APP_SP_AT_SCRATCH, true },
};
const uint32_t x64_push_end = 64;
static_assert(X64SyscallStubExtendedJump::stub_end - STUB_PATCH_LENGTH - 2 - 1 -
                      6 ==
                  x64_push_end,
              "X64SyscallStubExtendedJump layout changed");
static_assert(X64TrapInstructionStubExtendedJump::fake_syscall_no_end - 5 ==
                  x64_push_end,
              "X64TrapInstructionStubExtendedJump layout changed");

/**
 * The layout of an x86 extended jump patch after the push of the
 * application's stack pointer.
 */
struct X86StubLayout {
  // The 'pop %esp/%rsp' that restores the application's stack pointer. The
  // bail path of the syscall hook returns there.
  uint32_t pop;
  // The syscall (or trapping) instruction, 2 bytes on x86.
  uint32_t insn;
  // The copy of the patched instructions following it.
  uint32_t copy;
  uint32_t size;
};

template <typename Template> X86StubLayout x86_stub_layout() {
  X86StubLayout l;
  l.copy = Template::stub_end - STUB_PATCH_LENGTH;
  l.insn = l.copy - 2;
  l.pop = l.insn - 1;
  l.size = Template::size;
  return l;
}

X86StubLayout x86_stub_layout(PatchStub::Kind kind) {
  switch (kind) {
    case PatchStub::X86_SYSCALL_STUB:
      return x86_stub_layout<X86SyscallStubExtendedJump>();
    case PatchStub::X86_TRAP_INSTRUCTION_STUB:
      return x86_stub_layout<X86TrapInstructionStubExtendedJump>();
    case PatchStub::X64_SYSCALL_STUB:
      return x86_stub_layout<X64SyscallStubExtendedJump>();
    case PatchStub::X64_TRAP_INSTRUCTION_STUB:
      return x86_stub_layout<X64TrapInstructionStubExtendedJump>();
    default:
      FATAL() << "Not an x86 extended jump patch";
      return X86StubLayout();
  }
}

/** DWARF register numbers and other per-architecture parameters. */
template <typename Arch> struct CfiArch;

template <> struct CfiArch<X86Arch> {
  static constexpr uint8_t sp = 4;
  static constexpr uint8_t ra = 8; // eip
  static constexpr uint8_t flags = 9;
  static constexpr int8_t data_alignment = -4;
  // eax-edi except esp, eflags, xmm0-7.
  static vector<uint8_t> unchanged_regs() {
    return { 0, 1, 2, 3, 5, 6, 7, 9, 21, 22, 23, 24, 25, 26, 27, 28 };
  }
};

template <> struct CfiArch<X64Arch> {
  static constexpr uint8_t sp = 7;
  static constexpr uint8_t ra = 16; // rip
  static constexpr uint8_t flags = 49;
  static constexpr int8_t data_alignment = -8;
  // rax-r15 except rsp, rflags, xmm0-15.
  static vector<uint8_t> unchanged_regs() {
    vector<uint8_t> regs;
    for (uint8_t r = 0; r <= 32; ++r) {
      if (r != sp && r != ra) {
        regs.push_back(r);
      }
    }
    regs.push_back(flags);
    return regs;
  }
};

template <> struct CfiArch<ARM64Arch> {
  static constexpr uint8_t sp = 31;
  // The return address column is pc, not x30: the caller's x30 is the
  // application's x30, not the return address.
  static constexpr uint8_t ra = 32;
  static constexpr int8_t data_alignment = -8;
  // x0-x30, v0-v31.
  static vector<uint8_t> unchanged_regs() {
    vector<uint8_t> regs;
    for (uint8_t r = 0; r <= 30; ++r) {
      regs.push_back(r);
    }
    for (uint8_t r = 64; r <= 95; ++r) {
      regs.push_back(r);
    }
    return regs;
  }
};

template <typename Arch>
remote_ptr<preload_thread_locals<Arch>> thread_locals() {
  return AddressSpace::preload_thread_locals_start()
      .cast<preload_thread_locals<Arch>>();
}

/**
 * The rules for the application's frame at the patch site, while the
 * application's stack pointer is where |app_sp| says. For a patch that
 * returns, the CFA is above the return address the 'ret' pops.
 */
template <typename Arch>
void x86_app_frame(CfiProgram& prog, const PatchStub& stub,
                   X86AppSp app_sp) {
  typedef CfiArch<Arch> C;
  const size_t word = sizeof(typename Arch::unsigned_word);
  uint64_t adjust = stub.returns ? (stub.popped_regs.size() + 1) * word : 0;
  switch (app_sp) {
    case APP_SP_IN_SP:
      prog.def_cfa(C::sp, adjust);
      break;
    case APP_SP_AT_SCRATCH:
      prog.def_cfa_expression(
          Expr()
              .constu(REMOTE_PTR_FIELD(thread_locals<Arch>(), stub_scratch_1)
                          .as_int())
              .deref()
              .plus_uconst(adjust));
      break;
    case APP_SP_AT_SP:
      prog.def_cfa_expression(
          Expr().breg(C::sp, 0).deref().plus_uconst(adjust));
      break;
  }
}

template <typename Arch>
void x86_flags(CfiProgram& prog, bool changed) {
  typedef CfiArch<Arch> C;
  if (changed) {
    prog.val_expression(
        C::flags,
        Expr()
            .constu(
                REMOTE_PTR_FIELD(thread_locals<Arch>(), saved_flags).as_int())
            .deref_size(2));
  } else {
    prog.same_value(C::flags);
  }
}

/**
 * The CFI of an x86 extended jump patch.
 *
 * The caller frame is the patched function. Wherever the application's
 * stack pointer is restored, the extended jump patch is in the
 * application's state at the patch site, so the caller frame has the same
 * stack pointer and registers. Its pc is the end of the patched code region,
 * where the extended jump patch (or, on the normal path, the syscall hook)
 * continues. Where the stack setup is in effect, the application's stack
 * pointer is in stub_scratch_1 or on top of the stack.
 *
 * If the copied instructions are pops followed by a 'ret', execution doesn't
 * continue at the end of the patched code region. The caller frame is then
 * the caller of the patched function, with the return address and the
 * popped registers on the application's stack.
 */
template <typename Arch>
void x86_stub_cfi(CfiProgram& prog, const PatchStub& stub) {
  typedef CfiArch<Arch> C;
  const size_t word = sizeof(typename Arch::unsigned_word);
  X86StubLayout l = x86_stub_layout(stub.kind);

  if (stub.returns) {
    // The return address is at CFA - word, and the registers the copied
    // instructions pop are below it.
    prog.offset(C::ra, 1);
    size_t n = stub.popped_regs.size();
    for (size_t i = 0; i < n; ++i) {
      prog.offset(stub.popped_regs[i], n + 1 - i);
    }
  } else {
    prog.val_expression(C::ra,
                        Expr().constu(stub.return_addr.register_value()));
  }

  const X86Row* rows;
  size_t nrows;
  uint32_t push_end;
  if (Arch::arch() == x86) {
    rows = x86_stack_setup;
    nrows = sizeof(x86_stack_setup) / sizeof(x86_stack_setup[0]);
    push_end = x86_push_end;
  } else {
    rows = x64_stack_setup;
    nrows = sizeof(x64_stack_setup) / sizeof(x64_stack_setup[0]);
    push_end = x64_push_end;
  }
  bool flags_changed = false;
  for (size_t i = 0; i < nrows; ++i) {
    prog.advance_to(rows[i].offset);
    x86_app_frame<Arch>(prog, stub, rows[i].app_sp);
    if (rows[i].flags_changed != flags_changed) {
      x86_flags<Arch>(prog, rows[i].flags_changed);
      flags_changed = rows[i].flags_changed;
    }
  }
  // The call of the syscall hook (and, for trapping instruction patches, the
  // setting of eax before it).
  prog.advance_to(push_end);
  x86_app_frame<Arch>(prog, stub, APP_SP_AT_SP);
  // The syscall hook restores the flags before returning to the bail path.
  prog.advance_to(l.pop);
  x86_flags<Arch>(prog, false);
  // The syscall instruction and the copy of the patched code region.
  prog.advance_to(l.insn);
  x86_app_frame<Arch>(prog, stub, APP_SP_IN_SP);
  if (stub.returns) {
    uint32_t offset = l.copy;
    size_t n = stub.popped_regs.size();
    for (size_t i = 0; i < n; ++i) {
      // Pop sizes: 1 byte, 2 with a REX prefix (r8-r15).
      offset += stub.popped_regs[i] >= 8 ? 2 : 1;
      prog.advance_to(offset);
      prog.def_cfa(C::sp, (n - i) * word);
      prog.same_value(stub.popped_regs[i]);
    }
  }
}

// movk x8, preload_thread_locals >> 16, lsl 16
const uint32_t arm64_movk_x8_thread_locals = 0xf2ae0028;
// stp x15, x30, [x8, stub_scratch_2 - preload_thread_locals]
const uint32_t arm64_stp_x15_x30_scratch2 = 0xa906f90f;
// Decoded from those, rather than taken from preload_thread_locals<ARM64Arch>,
// whose address depends on the page size of the architecture rr is built
// for.
const uint64_t arm64_thread_locals =
    uint64_t((arm64_movk_x8_thread_locals >> 5) & 0xffff) << 16;
const uint64_t arm64_scratch2_offset =
    ((arm64_stp_x15_x30_scratch2 >> 15) & 0x7f) * 8;

/**
 * The CFI of an aarch64 extended jump patch (see
 * encode_extended_jump_aarch64 in Monkeypatcher.cc). The stack pointer
 * doesn't change, but x8, x15 and x30 do:
 *
 *   0:  cmp x8, 1024
 *   4:  b.hi .Lnosys
 *   8:  movk x8, preload_thread_locals >> 16, lsl 16
 *       // x8 is now preload_thread_locals + the syscall number (<= 1024)
 *   12: stp x15, x30, [x8, stub_scratch_2 - preload_thread_locals]
 *   16: movz/movk x30, syscall hook address  // n instructions
 *       blr x30
 *       // The syscall hook restored x8, and saved x15 and x30 at
 *       // stub_scratch_2.
 *       ldp x15, x30, [x15]
 *       b .Lreturn
 *       // The bail path of the syscall hook returns here.
 *       ldp x15, x30, [x15]
 *   .Lnosys:
 *       svc 0
 *   .Lreturn:
 *       b return_addr
 *       .quad return_addr
 */
void arm64_stub_cfi(CfiProgram& prog, const PatchStub& stub) {
  typedef CfiArch<ARM64Arch> C;
  uint64_t scratch2 = arm64_thread_locals + arm64_scratch2_offset;
  // The number of instructions loading the syscall hook address.
  uint32_t n = (stub.size - 48) / 4;
  prog.val_expression(C::ra,
                      Expr().constu(stub.return_addr.register_value()));
  prog.advance_to(12);
  prog.val_expression(8, Expr().breg(8, 0).constu(0xffff).op(DW_OP_and));
  prog.advance_to(16);
  prog.expression(15, Expr().breg(8, arm64_scratch2_offset));
  prog.expression(30, Expr().breg(8, arm64_scratch2_offset + 8));
  // After the blr.
  prog.advance_to(20 + 4 * n);
  prog.same_value(8);
  prog.expression(15, Expr().constu(scratch2));
  prog.expression(30, Expr().constu(scratch2 + 8));
  prog.advance_to(24 + 4 * n);
  prog.same_value(15);
  prog.same_value(30);
  prog.advance_to(28 + 4 * n);
  prog.expression(15, Expr().constu(scratch2));
  prog.expression(30, Expr().constu(scratch2 + 8));
  prog.advance_to(32 + 4 * n);
  prog.same_value(15);
  prog.same_value(30);
}

template <typename Arch>
void stub_cfi(CfiProgram& prog, const PatchStub& stub) {
  x86_stub_cfi<Arch>(prog, stub);
}

template <>
void stub_cfi<ARM64Arch>(CfiProgram& prog, const PatchStub& stub) {
  arm64_stub_cfi(prog, stub);
}

const char* stub_symbol_name(PatchStub::Kind kind) {
  switch (kind) {
    case PatchStub::X86_TRAP_INSTRUCTION_STUB:
    case PatchStub::X64_TRAP_INSTRUCTION_STUB:
      return "rr_rdtsc_stub";
    default:
      return "rr_syscall_stub";
  }
}

void align(vector<uint8_t>& v, size_t alignment) {
  v.resize((v.size() + alignment - 1) / alignment * alignment);
}

size_t add_string(vector<uint8_t>& strtab, const char* s) {
  size_t offset = strtab.size();
  strtab.insert(strtab.end(), s, s + strlen(s) + 1);
  return offset;
}

} // anonymous namespace

template <typename Arch>
static vector<uint8_t> build_elf_arch(const vector<MemoryRange>& pages,
                                      const vector<PatchStub>& stubs) {
  typedef CfiArch<Arch> C;
  typedef typename Arch::unsigned_word Addr;
  const size_t word = sizeof(Addr);

  // .debug_frame: a CIE, then an FDE per extended jump patch.
  vector<uint8_t> frame;
  {
    vector<uint8_t> cie;
    push_bytes(cie, (uint32_t)0xffffffff); // CIE id
    cie.push_back(1);                      // version
    cie.push_back(0);                      // augmentation ""
    push_uleb(cie, 1);                     // code alignment factor
    push_sleb(cie, C::data_alignment);
    cie.push_back(C::ra);
    CfiProgram prog;
    prog.def_cfa(C::sp, 0);
    for (uint8_t reg : C::unchanged_regs()) {
      prog.same_value(reg);
    }
    cie.insert(cie.end(), prog.insns.begin(), prog.insns.end());
    while ((cie.size() + 4) % word) {
      cie.push_back(DW_CFA_nop);
    }
    push_bytes(frame, (uint32_t)cie.size());
    frame.insert(frame.end(), cie.begin(), cie.end());
  }
  for (const auto& stub : stubs) {
    vector<uint8_t> fde;
    push_bytes(fde, (uint32_t)0); // CIE pointer
    push_bytes(fde, (Addr)stub.addr.as_int());
    push_bytes(fde, (Addr)stub.size);
    CfiProgram prog;
    // The CIE's CFA rule.
    prog.def_cfa(C::sp, 0);
    prog.insns.clear();
    stub_cfi<Arch>(prog, stub);
    fde.insert(fde.end(), prog.insns.begin(), prog.insns.end());
    while ((fde.size() + 4) % word) {
      fde.push_back(DW_CFA_nop);
    }
    push_bytes(frame, (uint32_t)fde.size());
    frame.insert(frame.end(), fde.begin(), fde.end());
  }

  // Section indices: a .text section per page, then these.
  const uint16_t first_text = 1;
  const uint16_t debug_frame_index = first_text + pages.size();
  const uint16_t symtab_index = debug_frame_index + 1;
  const uint16_t strtab_index = symtab_index + 1;
  const uint16_t shstrtab_index = strtab_index + 1;
  const uint16_t nsections = shstrtab_index + 1;

  vector<uint8_t> strtab(1, 0);
  vector<uint8_t> symtab(sizeof(typename Arch::ElfSym), 0);
  size_t page_index = 0;
  for (const auto& stub : stubs) {
    while (!pages[page_index].contains(stub.addr)) {
      ++page_index;
    }
    typename Arch::ElfSym sym;
    memset(&sym, 0, sizeof(sym));
    sym.st_name = add_string(strtab, stub_symbol_name(stub.kind));
    sym.st_value = stub.addr.as_int();
    sym.st_size = stub.size;
    sym.st_info = ELF32_ST_INFO(STB_LOCAL, STT_FUNC);
    sym.st_shndx = first_text + page_index;
    push_bytes(symtab, sym);
  }

  vector<uint8_t> shstrtab(1, 0);
  vector<typename Arch::ElfShdr> shdrs(nsections);
  memset(shdrs.data(), 0, shdrs.size() * sizeof(shdrs[0]));

  vector<uint8_t> out(sizeof(typename Arch::ElfEhdr) +
                      pages.size() * sizeof(typename Arch::ElfPhdr));
  for (size_t i = 0; i < pages.size(); ++i) {
    typename Arch::ElfPhdr phdr;
    memset(&phdr, 0, sizeof(phdr));
    phdr.p_type = PT_LOAD;
    phdr.p_vaddr = phdr.p_paddr = pages[i].start().as_int();
    phdr.p_memsz = pages[i].size();
    phdr.p_flags = PF_R | PF_X;
    phdr.p_align = page_size();
    memcpy(out.data() + sizeof(typename Arch::ElfEhdr) + i * sizeof(phdr),
           &phdr, sizeof(phdr));

    auto& sh = shdrs[first_text + i];
    string name = i == 0 ? string(".text") : ".text." + to_string(i);
    sh.sh_name = add_string(shstrtab, name.c_str());
    sh.sh_type = SHT_NOBITS;
    sh.sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    sh.sh_addr = pages[i].start().as_int();
    sh.sh_offset = out.size();
    sh.sh_size = pages[i].size();
    sh.sh_addralign = 16;
  }

  auto add_section = [&](uint16_t index, const char* name, uint32_t type,
                         const vector<uint8_t>& contents, size_t alignment) {
    align(out, alignment);
    auto& sh = shdrs[index];
    sh.sh_name = add_string(shstrtab, name);
    sh.sh_type = type;
    sh.sh_offset = out.size();
    sh.sh_size = contents.size();
    sh.sh_addralign = alignment;
    out.insert(out.end(), contents.begin(), contents.end());
  };
  add_section(debug_frame_index, ".debug_frame", SHT_PROGBITS, frame, word);
  add_section(symtab_index, ".symtab", SHT_SYMTAB, symtab, word);
  shdrs[symtab_index].sh_link = strtab_index;
  // All symbols are local.
  shdrs[symtab_index].sh_info = stubs.size() + 1;
  shdrs[symtab_index].sh_entsize = sizeof(typename Arch::ElfSym);
  add_section(strtab_index, ".strtab", SHT_STRTAB, strtab, 1);
  // Add .shstrtab's own name before adding its contents.
  size_t shstrtab_name = add_string(shstrtab, ".shstrtab");
  add_section(shstrtab_index, ".shstrtab", SHT_STRTAB, shstrtab, 1);
  shdrs[shstrtab_index].sh_name = shstrtab_name;

  align(out, word);
  size_t shoff = out.size();
  const uint8_t* p = reinterpret_cast<const uint8_t*>(shdrs.data());
  out.insert(out.end(), p, p + shdrs.size() * sizeof(shdrs[0]));

  typename Arch::ElfEhdr ehdr;
  memset(&ehdr, 0, sizeof(ehdr));
  memcpy(ehdr.e_ident, ELFMAG, SELFMAG);
  ehdr.e_ident[EI_CLASS] = Arch::elfclass;
  ehdr.e_ident[EI_DATA] = Arch::elfendian;
  ehdr.e_ident[EI_VERSION] = EV_CURRENT;
  ehdr.e_ident[EI_OSABI] = ELFOSABI_SYSV;
  ehdr.e_type = ET_DYN;
  ehdr.e_machine = Arch::elfmachine;
  ehdr.e_version = EV_CURRENT;
  ehdr.e_phoff = pages.empty() ? 0 : sizeof(ehdr);
  ehdr.e_shoff = shoff;
  ehdr.e_ehsize = sizeof(ehdr);
  ehdr.e_phentsize = sizeof(typename Arch::ElfPhdr);
  ehdr.e_phnum = pages.size();
  ehdr.e_shentsize = sizeof(typename Arch::ElfShdr);
  ehdr.e_shnum = nsections;
  ehdr.e_shstrndx = shstrtab_index;
  memcpy(out.data(), &ehdr, sizeof(ehdr));
  return out;
}

vector<uint8_t> PatchStubElf::build_elf() const {
  RR_ARCH_FUNCTION(build_elf_arch, arch, pages, stubs);
}

PatchStubElf::PatchStubElf(SupportedArch arch, vector<PatchStub> stubs)
    : arch(arch), stubs(std::move(stubs)) {
  for (const auto& stub : this->stubs) {
    // Each extended jump page is a page, and patches don't cross pages.
    MemoryRange page(floor_page_size(stub.addr.cast<void>()), page_size());
    if (pages.empty() || !(pages.back() == page)) {
      pages.push_back(page);
    }
  }
}

static vector<PatchStub> patch_stubs(Task* t) {
  vector<PatchStub> stubs;
  for (const auto& it : t->vm()->patch_stubs()) {
    stubs.push_back(it.second);
  }
  return stubs;
}

PatchStubElf::PatchStubElf(Task* t)
    : PatchStubElf(t->arch(), patch_stubs(t)) {}

bool PatchStubElf::contains(remote_ptr<void> addr) const {
  auto it = upper_bound(stubs.begin(), stubs.end(), addr,
                        [](remote_ptr<void> a, const PatchStub& stub) {
                          return a < stub.addr;
                        });
  if (it == stubs.begin()) {
    return false;
  }
  --it;
  return addr < it->addr + it->size;
}

bool PatchStubElf::covered_by(const PatchStubElf& other) const {
  if (arch != other.arch) {
    return stubs.empty();
  }
  // Both are in address order.
  size_t j = 0;
  for (const auto& stub : stubs) {
    while (j < other.stubs.size() && other.stubs[j].addr < stub.addr) {
      ++j;
    }
    if (j == other.stubs.size() || other.stubs[j] != stub) {
      return false;
    }
  }
  return true;
}

} // namespace rr
