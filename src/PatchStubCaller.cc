/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "PatchStubCaller.h"

#include <sstream>

using namespace std;

namespace rr {

uint32_t dwarf_sp_register(SupportedArch arch) {
  switch (arch) {
    case x86:
      return 4;
    case x86_64:
      return 7;
    case aarch64:
      return 31;
  }
  return 0;
}

uint32_t dwarf_pc_register(SupportedArch arch) {
  switch (arch) {
    case x86:
      return 8;
    case x86_64:
      return 16;
    case aarch64:
      return 32;
  }
  return 0;
}

static string missing_register(uint32_t reg) {
  stringstream ss;
  ss << "error: need the frame's value of register " << reg;
  return ss.str();
}

static string unreadable(remote_ptr<void> addr) {
  stringstream ss;
  ss << "error: can't read memory at " << addr;
  return ss.str();
}

string patch_stub_caller_registers(
    const PatchStub& stub, SupportedArch arch, remote_code_ptr pc,
    const function<bool(uint32_t reg, uint64_t* value)>& frame_register,
    const function<bool(remote_ptr<void> addr, uint64_t* value)>& read_word,
    map<uint32_t, uint64_t>* caller) {
  remote_ptr<uint8_t> addr = pc.to_data_ptr<uint8_t>();
  if (addr < stub.start || addr >= stub.start + stub.size) {
    return "error: the pc isn't in the extended jump patch";
  }
  uint32_t offset = addr - stub.start;
  uint64_t mask = arch == x86 ? 0xffffffff : ~uint64_t(0);
  uint32_t sp_reg = dwarf_sp_register(arch);

  // Rules are sorted by offset, and apply up to the next one.
  const PatchStubCfaRule* cfa_rule = nullptr;
  for (const PatchStubCfaRule& rule : stub.cfa_rules) {
    if (rule.offset <= offset) {
      cfa_rule = &rule;
    }
  }
  if (!cfa_rule) {
    return "error: no CFA rule at this pc";
  }
  uint64_t sp = 0;
  if (cfa_rule->kind != PatchStubCfaRule::DEREF_ADDR &&
      !frame_register(sp_reg, &sp)) {
    return missing_register(sp_reg);
  }
  uint64_t cfa = 0;
  switch (cfa_rule->kind) {
    case PatchStubCfaRule::SP_PLUS:
      cfa = sp + cfa_rule->value;
      break;
    case PatchStubCfaRule::DEREF_SP_PLUS:
    case PatchStubCfaRule::DEREF_ADDR: {
      remote_ptr<void> cfa_addr =
          ((cfa_rule->kind == PatchStubCfaRule::DEREF_ADDR ? 0 : sp) +
           cfa_rule->value) & mask;
      if (!read_word(cfa_addr, &cfa)) {
        return unreadable(cfa_addr);
      }
      break;
    }
  }
  cfa &= mask;
  (*caller)[sp_reg] = cfa;
  (*caller)[dwarf_pc_register(arch)] = stub.return_addr.as_int();

  // The rule of each register at this offset: its last one that applies.
  map<uint32_t, const PatchStubRegRule*> reg_rules;
  for (const PatchStubRegRule& rule : stub.reg_rules) {
    if (rule.offset <= offset) {
      reg_rules[rule.reg] = &rule;
    }
  }
  for (auto& it : reg_rules) {
    const PatchStubRegRule& rule = *it.second;
    uint64_t base = 0;
    if ((rule.kind == PatchStubRegRule::REG_PLUS ||
         rule.kind == PatchStubRegRule::DEREF_REG_PLUS) &&
        !frame_register(rule.base, &base)) {
      return missing_register(rule.base);
    }
    uint64_t value = 0;
    switch (rule.kind) {
      case PatchStubRegRule::SAME_VALUE:
        continue;
      case PatchStubRegRule::REG_PLUS:
        value = base + rule.value;
        break;
      case PatchStubRegRule::DEREF_REG_PLUS:
      case PatchStubRegRule::DEREF_ADDR: {
        remote_ptr<void> value_addr = (base + rule.value) & mask;
        if (!read_word(value_addr, &value)) {
          return unreadable(value_addr);
        }
        break;
      }
    }
    (*caller)[rule.reg] = value & mask;
  }
  return string();
}

} // namespace rr
