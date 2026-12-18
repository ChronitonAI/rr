/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#ifndef RR_PATCH_STUB_ELF_H_
#define RR_PATCH_STUB_ELF_H_

#include <stdint.h>

#include <vector>

#include "MemoryRange.h"
#include "PatchStub.h"
#include "kernel_abi.h"
#include "remote_ptr.h"

namespace rr {

class Task;

/**
 * The extended jump patches (see Monkeypatcher) in a tracee's address space,
 * and an ELF file that describes them to a debugger, so that it can unwind
 * from them into the patched code.
 *
 * The patches come from the address space's patch_stubs(), which the patch
 * events of the trace fill in during replay.
 */
class PatchStubElf {
public:
  /**
   * The extended jump patches in |t|'s address space, as they are now.
   */
  explicit PatchStubElf(Task* t);

  /**
   * The extended jump patches |stubs|, in address order, of an address space
   * of architecture |arch|.
   */
  PatchStubElf(SupportedArch arch, std::vector<PatchStub> stubs);

  bool empty() const { return stubs.empty(); }

  /**
   * Returns true if |other| describes every extended jump patch that this
   * describes, the same way. Extended jump patches are only ever added to an
   * address space, so a debugger that has loaded |other|'s ELF file can
   * unwind from every patch of this.
   */
  bool covered_by(const PatchStubElf& other) const;

  /**
   * An ELF shared object with a section for each page holding extended jump
   * patches, a symbol for each patch and DWARF CFI (.debug_frame) for each
   * patch. Its sections have no file contents. Its addresses are the
   * tracee's, so the debugger must load it with a load bias of 0.
   */
  std::vector<uint8_t> build_elf() const;

  /**
   * Returns true if |addr| is in one of the extended jump patches.
   */
  bool contains(remote_ptr<void> addr) const;

  /**
   * The start of the first page holding extended jump patches. Null if there
   * are none.
   */
  remote_ptr<void> first_page() const {
    return pages.empty() ? remote_ptr<void>() : pages[0].start();
  }

private:
  SupportedArch arch;
  // The pages holding at least one extended jump patch, in address order.
  std::vector<MemoryRange> pages;
  // The extended jump patches, in address order.
  std::vector<PatchStub> stubs;
};

} // namespace rr

#endif /* RR_PATCH_STUB_ELF_H_ */
