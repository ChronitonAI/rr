/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#ifndef RR_PATCH_STUB_ELF_H_
#define RR_PATCH_STUB_ELF_H_

#include <vector>

#include "Event.h"
#include "kernel_abi.h"

namespace rr {

/**
 * Make a copy of librrpreload's ELF file |original| that also describes
 * |stubs|, the extended jump patches of an address space in which
 * librrpreload's load bias is |bias|, as if they were part of librrpreload:
 * for each group of nearby stubs (in practice, each stub page) a PT_LOAD
 * segment and a NOBITS section at the stubs' addresses minus |bias|, a local
 * function symbol per stub, and .debug_frame CFI that unwinds each stub to
 * the patched code: the caller's pc is the stub's return address, its stack
 * pointer is the CFA that the stub's CFA rules give, and its other registers
 * are the stub's. Everything else is the original's. Returns an empty vector
 * if |original| isn't an ELF file for |arch| that we understand, or there's
 * nothing to describe.
 */
std::vector<uint8_t> preload_elf_with_patch_stubs(
    SupportedArch arch, const std::vector<uint8_t>& original, uint64_t bias,
    const std::vector<PatchStub>& stubs);

} // namespace rr

#endif /* RR_PATCH_STUB_ELF_H_ */
