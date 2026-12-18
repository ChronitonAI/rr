/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "PatchStubElf.h"

#include <elf.h>
#include <string.h>

#include <algorithm>

#include "log.h"

using namespace std;

namespace rr {

namespace {

// DWARF call frame instructions and expression operations.
enum {
  DW_CFA_nop = 0x00,
  DW_CFA_advance_loc1 = 0x02,
  DW_CFA_advance_loc2 = 0x03,
  DW_CFA_same_value = 0x08,
  DW_CFA_def_cfa = 0x0c,
  DW_CFA_def_cfa_expression = 0x0f,
  DW_CFA_val_offset = 0x14,
  DW_CFA_val_expression = 0x16,
  DW_CFA_advance_loc = 0x40,
  DW_OP_deref = 0x06,
  DW_OP_constu = 0x10,
  DW_OP_breg0 = 0x70,
};

struct ArchInfo {
  bool is_64;
  uint16_t machine;
  // DWARF register numbers.
  int sp_reg;
  int ra_reg;
  int data_align;
  // The registers the stubs don't change (as far as the patched code can
  // tell). Unwinding gives the caller the stub's values for these. sp and pc
  // have their own rules, and other registers are left unspecified.
  vector<int> same_value_regs;
};

bool get_arch_info(SupportedArch arch, ArchInfo* info) {
  switch (arch) {
    case x86_64:
      // rax, rdx, rcx, rbx, rsi, rdi, rbp, rsp, r8-r15 are 0-15, rip is 16,
      // xmm0-15 are 17-32, rflags is 49.
      *info = { true, EM_X86_64, 7, 16, -8, {} };
      for (int r = 0; r <= 32; ++r) {
        if (r != 7 && r != 16) {
          info->same_value_regs.push_back(r);
        }
      }
      info->same_value_regs.push_back(49);
      return true;
    case x86:
      // eax, ecx, edx, ebx, esp, ebp, esi, edi are 0-7, eip is 8, eflags is
      // 9, xmm0-7 are 21-28.
      *info = { false, EM_386, 4, 8, -4, { 0, 1, 2, 3, 5, 6, 7, 9 } };
      for (int r = 21; r <= 28; ++r) {
        info->same_value_regs.push_back(r);
      }
      return true;
    default:
      return false;
  }
}

struct Buf {
  vector<uint8_t> data;

  size_t size() const { return data.size(); }
  void u8(uint8_t v) { data.push_back(v); }
  void bytes(const void* p, size_t n) {
    data.insert(data.end(), (const uint8_t*)p, (const uint8_t*)p + n);
  }
  void u32(uint32_t v) { bytes(&v, sizeof(v)); }
  void addr(uint64_t v, bool is_64) {
    if (is_64) {
      bytes(&v, 8);
    } else {
      u32((uint32_t)v);
    }
  }
  void uleb(uint64_t v) {
    do {
      uint8_t b = v & 0x7f;
      v >>= 7;
      u8(v ? (b | 0x80) : b);
    } while (v);
  }
  void sleb(int64_t v) {
    while (true) {
      uint8_t b = v & 0x7f;
      v >>= 7;
      if ((v == 0 && !(b & 0x40)) || (v == -1 && (b & 0x40))) {
        u8(b);
        return;
      }
      u8(b | 0x80);
    }
  }
  void put_u32(size_t at, uint32_t v) { memcpy(data.data() + at, &v, 4); }
  void align(size_t n) {
    while (data.size() % n) {
      u8(0);
    }
  }
};

void cfa_expression(Buf& b, const Buf& expr) {
  b.u8(DW_CFA_def_cfa_expression);
  b.uleb(expr.size());
  b.bytes(expr.data.data(), expr.size());
}

void advance(Buf& b, uint32_t delta) {
  if (delta == 0) {
    return;
  }
  if (delta < 0x40) {
    b.u8(DW_CFA_advance_loc | delta);
  } else if (delta < 0x100) {
    b.u8(DW_CFA_advance_loc1);
    b.u8(delta);
  } else {
    DEBUG_ASSERT(delta < 0x10000);
    b.u8(DW_CFA_advance_loc2);
    uint16_t d = delta;
    b.bytes(&d, 2);
  }
}

// Pad the CIE or FDE starting at |start| with nops to a multiple of the
// address size and fill in its length.
void finish_entry(Buf& b, size_t start, size_t addr_size) {
  while ((b.size() - start) % addr_size) {
    b.u8(DW_CFA_nop);
  }
  b.put_u32(start, b.size() - start - 4);
}

/**
 * .debug_frame entries for |stubs|, to be appended to a .debug_frame section
 * of |section_offset| bytes: a CIE, and an FDE per stub at |rel(stub start)|.
 * The CFI's own addresses (the return address, the scratch slot) are runtime
 * addresses, which the debugger doesn't relocate.
 */
template <typename Rel>
vector<uint8_t> build_debug_frame(const ArchInfo& a,
                                  const vector<const PatchStub*>& stubs,
                                  size_t section_offset, Rel rel) {
  size_t addr_size = a.is_64 ? 8 : 4;
  Buf b;
  size_t cie = b.size();
  b.u32(0);          // length
  b.u32(0xffffffff); // CIE id
  b.u8(3);           // version (DWARF 3: uleb return address register)
  b.u8(0);           // no augmentation
  b.uleb(1);         // code alignment factor
  b.sleb(a.data_align);
  b.uleb(a.ra_reg);
  for (int r : a.same_value_regs) {
    b.u8(DW_CFA_same_value);
    b.uleb(r);
  }
  // The caller's stack pointer is the CFA.
  b.u8(DW_CFA_val_offset);
  b.uleb(a.sp_reg);
  b.uleb(0);
  finish_entry(b, cie, addr_size);

  for (const PatchStub* stub : stubs) {
    size_t fde = b.size();
    b.u32(0);                          // length
    b.u32(section_offset + cie);       // CIE pointer: section offset
    b.addr(rel(stub->start.as_int()), a.is_64);
    b.addr(stub->size, a.is_64);
    // The caller is the patched code at the stub's return address.
    Buf ra;
    ra.u8(DW_OP_constu);
    ra.uleb(stub->return_addr.as_int());
    b.u8(DW_CFA_val_expression);
    b.uleb(a.ra_reg);
    b.uleb(ra.size());
    b.bytes(ra.data.data(), ra.size());

    uint32_t loc = 0;
    for (const PatchStubCfaRule& rule : stub->cfa_rules) {
      if (rule.offset < loc || rule.offset >= stub->size) {
        break;
      }
      advance(b, rule.offset - loc);
      loc = rule.offset;
      Buf expr;
      switch (rule.kind) {
        case PatchStubCfaRule::SP_PLUS:
          if (rule.value >= 0) {
            b.u8(DW_CFA_def_cfa);
            b.uleb(a.sp_reg);
            b.uleb(rule.value);
            continue;
          }
          expr.u8(DW_OP_breg0 + a.sp_reg);
          expr.sleb(rule.value);
          break;
        case PatchStubCfaRule::DEREF_SP_PLUS:
          expr.u8(DW_OP_breg0 + a.sp_reg);
          expr.sleb(rule.value);
          expr.u8(DW_OP_deref);
          break;
        case PatchStubCfaRule::DEREF_ADDR:
          expr.u8(DW_OP_constu);
          expr.uleb((uint64_t)rule.value);
          expr.u8(DW_OP_deref);
          break;
      }
      cfa_expression(b, expr);
    }
    finish_entry(b, fde, addr_size);
  }
  return b.data;
}

const char stub_symbol_name[] = "rr_extended_jump_patch";
const char stub_section_name[] = ".rr_patch_stubs";

template <typename T>
bool read_at(const vector<uint8_t>& file, uint64_t offset, T* out) {
  if (offset > file.size() || file.size() - offset < sizeof(T)) {
    return false;
  }
  memcpy(out, file.data() + offset, sizeof(T));
  return true;
}

template <typename T>
bool read_array(const vector<uint8_t>& file, uint64_t offset, size_t count,
                vector<T>* out) {
  if (offset > file.size() || (file.size() - offset) / sizeof(T) < count) {
    return false;
  }
  out->resize(count);
  memcpy(out->data(), file.data() + offset, count * sizeof(T));
  return true;
}

template <typename Ehdr, typename Phdr, typename Shdr, typename Sym>
vector<uint8_t> build_elf(const ArchInfo& a, const vector<uint8_t>& orig,
                          uint64_t bias,
                          const vector<const PatchStub*>& stubs) {
  Ehdr eh;
  if (!read_at(orig, 0, &eh) || memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
      eh.e_ident[EI_CLASS] != (a.is_64 ? ELFCLASS64 : ELFCLASS32) ||
      eh.e_machine != a.machine || eh.e_shentsize != sizeof(Shdr) ||
      eh.e_phentsize != sizeof(Phdr) || eh.e_shnum == 0 ||
      eh.e_shstrndx >= eh.e_shnum) {
    LOG(warn) << "librrpreload isn't an ELF file we understand";
    return vector<uint8_t>();
  }
  vector<Shdr> shdrs;
  vector<Phdr> phdrs;
  if (!read_array(orig, eh.e_shoff, eh.e_shnum, &shdrs) ||
      !read_array(orig, eh.e_phoff, eh.e_phnum, &phdrs)) {
    return vector<uint8_t>();
  }
  auto section_contents = [&](const Shdr& s, string* out) {
    if (s.sh_type == SHT_NOBITS || s.sh_offset > orig.size() ||
        orig.size() - s.sh_offset < s.sh_size) {
      return false;
    }
    out->assign((const char*)orig.data() + s.sh_offset, s.sh_size);
    return true;
  };
  string shstrtab;
  if (!section_contents(shdrs[eh.e_shstrndx], &shstrtab)) {
    return vector<uint8_t>();
  }
  auto name_of = [&](const Shdr& s) -> string {
    if (s.sh_name >= shstrtab.size()) {
      return string();
    }
    return string(shstrtab.c_str() + s.sh_name);
  };
  auto add_name = [&](const char* name) -> uint32_t {
    uint32_t ret = shstrtab.size();
    shstrtab += name;
    shstrtab += '\0';
    return ret;
  };

  // Stub addresses relative to the load bias, as the debugger will relocate
  // them (modulo the address size: stubs below librrpreload wrap around).
  uint64_t mask = a.is_64 ? ~uint64_t(0) : 0xffffffff;
  auto rel = [&](uint64_t addr) { return (addr - bias) & mask; };

  // A NOBITS section and a PT_LOAD segment for each group of nearby stubs
  // (in practice, each stub page), so that debuggers attribute the stubs'
  // addresses to librrpreload.
  struct Group {
    uint64_t start;
    uint64_t end;
  };
  vector<Group> groups;
  vector<size_t> stub_group;
  for (const PatchStub* stub : stubs) {
    uint64_t start = stub->start.as_int();
    uint64_t end = start + stub->size;
    if (groups.empty() || start < groups.back().end ||
        start - groups.back().end >= 4096) {
      groups.push_back({ start, end });
    } else {
      groups.back().end = end;
    }
    stub_group.push_back(groups.size() - 1);
  }

  int symtab_index = -1;
  int debug_frame_index = -1;
  for (size_t i = 0; i < shdrs.size(); ++i) {
    if (shdrs[i].sh_type == SHT_SYMTAB) {
      symtab_index = i;
    } else if (name_of(shdrs[i]) == ".debug_frame") {
      debug_frame_index = i;
    }
  }

  // New sections go at the end, so existing section indices (in symbols)
  // stay valid.
  size_t first_group = shdrs.size();
  {
    uint32_t name = add_name(stub_section_name);
    for (const Group& g : groups) {
      Shdr s;
      memset(&s, 0, sizeof(s));
      s.sh_name = name;
      s.sh_type = SHT_NOBITS;
      s.sh_flags = SHF_ALLOC | SHF_EXECINSTR;
      s.sh_addr = rel(g.start);
      s.sh_size = g.end - g.start;
      s.sh_addralign = 1;
      shdrs.push_back(s);
    }
  }
  if (debug_frame_index < 0) {
    Shdr s;
    memset(&s, 0, sizeof(s));
    s.sh_name = add_name(".debug_frame");
    s.sh_type = SHT_PROGBITS;
    s.sh_addralign = a.is_64 ? 8 : 4;
    debug_frame_index = shdrs.size();
    shdrs.push_back(s);
  }
  int strtab_index;
  if (symtab_index < 0) {
    Shdr st;
    memset(&st, 0, sizeof(st));
    st.sh_name = add_name(".symtab");
    st.sh_type = SHT_SYMTAB;
    st.sh_info = 1;
    st.sh_addralign = a.is_64 ? 8 : 4;
    st.sh_entsize = sizeof(Sym);
    Shdr str;
    memset(&str, 0, sizeof(str));
    str.sh_name = add_name(".strtab");
    str.sh_type = SHT_STRTAB;
    str.sh_addralign = 1;
    symtab_index = shdrs.size();
    strtab_index = symtab_index + 1;
    st.sh_link = strtab_index;
    shdrs.push_back(st);
    shdrs.push_back(str);
  } else {
    strtab_index = shdrs[symtab_index].sh_link;
    if (strtab_index <= 0 || strtab_index >= (int)eh.e_shnum) {
      return vector<uint8_t>();
    }
  }

  // .debug_frame: the existing contents, if any, then ours.
  string debug_frame;
  if (shdrs[debug_frame_index].sh_size) {
    section_contents(shdrs[debug_frame_index], &debug_frame);
  }
  vector<uint8_t> our_frames =
      build_debug_frame(a, stubs, debug_frame.size(), rel);
  debug_frame.append((const char*)our_frames.data(), our_frames.size());

  // .symtab: our (local) symbols go after the existing local symbols.
  vector<Sym> old_syms;
  string strtab("\0", 1);
  size_t num_old_locals = 1;
  if (shdrs[symtab_index].sh_size) {
    string contents;
    if (!section_contents(shdrs[symtab_index], &contents) ||
        !section_contents(shdrs[strtab_index], &strtab)) {
      return vector<uint8_t>();
    }
    old_syms.resize(contents.size() / sizeof(Sym));
    memcpy(old_syms.data(), contents.data(), old_syms.size() * sizeof(Sym));
    num_old_locals = min<size_t>(shdrs[symtab_index].sh_info, old_syms.size());
  } else {
    old_syms.resize(1);
    memset(old_syms.data(), 0, sizeof(Sym));
  }
  uint32_t stub_name = strtab.size();
  strtab += stub_symbol_name;
  strtab += '\0';
  vector<Sym> syms(old_syms.begin(), old_syms.begin() + num_old_locals);
  for (size_t i = 0; i < stubs.size(); ++i) {
    Sym s;
    memset(&s, 0, sizeof(s));
    s.st_name = stub_name;
    s.st_info = (STB_LOCAL << 4) | STT_FUNC;
    s.st_shndx = first_group + stub_group[i];
    s.st_value = rel(stubs[i]->start.as_int());
    s.st_size = stubs[i]->size;
    syms.push_back(s);
  }
  syms.insert(syms.end(), old_syms.begin() + num_old_locals, old_syms.end());

  for (size_t i = 0; i < groups.size(); ++i) {
    Phdr p;
    memset(&p, 0, sizeof(p));
    p.p_type = PT_LOAD;
    p.p_flags = PF_R | PF_X;
    p.p_vaddr = p.p_paddr = rel(groups[i].start);
    p.p_offset = p.p_vaddr % 4096;
    p.p_filesz = 0;
    p.p_memsz = groups[i].end - groups[i].start;
    p.p_align = 4096;
    phdrs.push_back(p);
  }

  // The new file: the original, then the new contents and tables. What they
  // replace stays in the file, unreferenced.
  Buf f;
  f.bytes(orig.data(), orig.size());
  f.align(8);
  Shdr& df = shdrs[debug_frame_index];
  df.sh_offset = f.size();
  df.sh_size = debug_frame.size();
  f.bytes(debug_frame.data(), debug_frame.size());
  f.align(8);
  Shdr& st = shdrs[symtab_index];
  st.sh_offset = f.size();
  st.sh_size = syms.size() * sizeof(Sym);
  st.sh_info = num_old_locals + stubs.size();
  f.bytes(syms.data(), syms.size() * sizeof(Sym));
  Shdr& str = shdrs[strtab_index];
  str.sh_offset = f.size();
  str.sh_size = strtab.size();
  f.bytes(strtab.data(), strtab.size());
  Shdr& shstr = shdrs[eh.e_shstrndx];
  shstr.sh_offset = f.size();
  shstr.sh_size = shstrtab.size();
  f.bytes(shstrtab.data(), shstrtab.size());
  f.align(8);
  eh.e_phoff = f.size();
  eh.e_phnum = phdrs.size();
  f.bytes(phdrs.data(), phdrs.size() * sizeof(Phdr));
  f.align(8);
  eh.e_shoff = f.size();
  eh.e_shnum = shdrs.size();
  f.bytes(shdrs.data(), shdrs.size() * sizeof(Shdr));
  memcpy(f.data.data(), &eh, sizeof(eh));
  return f.data;
}

} // namespace

vector<uint8_t> preload_elf_with_patch_stubs(SupportedArch arch,
                                             const vector<uint8_t>& original,
                                             uint64_t bias,
                                             const vector<PatchStub>& stubs) {
  ArchInfo a;
  if (stubs.empty() || !get_arch_info(arch, &a)) {
    return vector<uint8_t>();
  }
  vector<const PatchStub*> sorted;
  for (const PatchStub& stub : stubs) {
    if (stub.size && !stub.cfa_rules.empty()) {
      sorted.push_back(&stub);
    }
  }
  if (sorted.empty()) {
    return vector<uint8_t>();
  }
  sort(sorted.begin(), sorted.end(),
       [](const PatchStub* x, const PatchStub* y) { return x->start < y->start; });
  if (a.is_64) {
    return build_elf<Elf64_Ehdr, Elf64_Phdr, Elf64_Shdr, Elf64_Sym>(
        a, original, bias, sorted);
  }
  return build_elf<Elf32_Ehdr, Elf32_Phdr, Elf32_Shdr, Elf32_Sym>(
      a, original, bias, sorted);
}

} // namespace rr
