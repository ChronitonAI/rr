/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#ifndef RR_PATCH_STUB_CALLER_H_
#define RR_PATCH_STUB_CALLER_H_

#include <functional>
#include <map>
#include <string>

#include "Event.h"
#include "kernel_abi.h"
#include "remote_code_ptr.h"

namespace rr {

/**
 * The DWARF register numbers of the stack pointer and of the program counter
 * (the return address column) of |arch|.
 */
uint32_t dwarf_sp_register(SupportedArch arch);
uint32_t dwarf_pc_register(SupportedArch arch);

/**
 * Unwind a frame at |pc| in the extended jump patch |stub|, using the rules
 * that the trace recorded for it. The caller is the patched code.
 *
 * |frame_register| gets the frame's value of a DWARF register, and returns
 * false if it doesn't know the value. |read_word| reads a word of tracee
 * memory.
 *
 * On success, returns an empty string and fills |caller| with the registers
 * that have a different value in the caller, by DWARF register number. That
 * always includes the pc and the stack pointer, which is also the frame's CFA.
 * On failure, returns an error message.
 */
std::string patch_stub_caller_registers(
    const PatchStub& stub, SupportedArch arch, remote_code_ptr pc,
    const std::function<bool(uint32_t reg, uint64_t* value)>& frame_register,
    const std::function<bool(remote_ptr<void> addr, uint64_t* value)>&
        read_word,
    std::map<uint32_t, uint64_t>* caller);

} // namespace rr

#endif /* RR_PATCH_STUB_CALLER_H_ */
