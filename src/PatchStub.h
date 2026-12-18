/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#ifndef RR_PATCH_STUB_H_
#define RR_PATCH_STUB_H_

#include <stdint.h>

#include <vector>

#include "remote_code_ptr.h"
#include "remote_ptr.h"

namespace rr {

/**
 * An extended jump patch (see Monkeypatcher), as the patch event that
 * created it records it: what a debugger needs to unwind from it (see
 * PatchStubElf).
 */
struct PatchStub {
  enum Kind : uint8_t {
    // The assembly templates of the same names (see assembly_templates.py).
    X86_SYSCALL_STUB,               // X86SyscallStubExtendedJump
    X86_TRAP_INSTRUCTION_STUB,      // X86TrapInstructionStubExtendedJump
    X64_SYSCALL_STUB,               // X64SyscallStubExtendedJump
    X64_TRAP_INSTRUCTION_STUB,      // X64TrapInstructionStubExtendedJump
    // The code encode_extended_jump_aarch64 writes.
    ARM64_SYSCALL_STUB,
  };

  remote_ptr<uint8_t> addr;
  // Zero when there is no extended jump patch.
  uint32_t size = 0;
  Kind kind = X64_SYSCALL_STUB;
  // The start of the patched code region.
  remote_ptr<uint8_t> patch_addr;
  // The end of the patched code region, where execution continues after the
  // syscall (or trapping) instruction.
  remote_code_ptr return_addr;
  // x86-64: whether the instructions of the patched code region that follow
  // the syscall instruction are 'pop's followed by a 'ret', and the DWARF
  // numbers of the popped registers, in order. The extended jump patch then
  // returns to the caller of the patched function instead of continuing at
  // |return_addr|.
  bool returns = false;
  std::vector<uint8_t> popped_regs;

  bool operator==(const PatchStub& o) const {
    return addr == o.addr && size == o.size && kind == o.kind &&
           patch_addr == o.patch_addr && return_addr == o.return_addr &&
           returns == o.returns && popped_regs == o.popped_regs;
  }
  bool operator!=(const PatchStub& o) const { return !(*this == o); }
};

} // namespace rr

#endif /* RR_PATCH_STUB_H_ */
