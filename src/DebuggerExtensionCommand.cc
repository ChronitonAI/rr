/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "DebuggerExtensionCommand.h"

#include <sstream>

#include "GdbServerRegister.h"
#include "PatchStubCaller.h"
#include "ReplayTask.h"
#include "TraceFrame.h"
#include "log.h"
#include "util.h"

using namespace std;

namespace rr {

static SimpleDebuggerExtensionCommand elapsed_time(
    "elapsed-time",
    "Print elapsed time (in seconds) since the start of the trace, in the"
    " 'record' timeline.",
    [](GdbServer&, Task* t, const vector<string>&) {
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }

      ReplayTask* replay_t = static_cast<ReplayTask*>(t);
      double elapsed_time = replay_t->current_trace_frame().monotonic_time() -
                            replay_t->session().get_trace_start_time();

      return string("Elapsed Time (s): ") + to_string(elapsed_time);
    });

static SimpleDebuggerExtensionCommand absolute_time(
    "absolute-time",
    "Print absolute time (in seconds) from the monotonic clock in the"
    " 'record' timeline.",
    [](GdbServer&, Task* t, const vector<string>&) {
      auto replay_t = static_cast<ReplayTask*>(t);
      auto elapsed_time = replay_t->current_trace_frame().monotonic_time();

      return string("Absolute Time (s): ") + to_string(elapsed_time);
    });

static SimpleDebuggerExtensionCommand when(
    "when", "Print the number of the last completely replayed rr event.",
    [](GdbServer&, Task* t, const vector<string>&) {
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }
      // The current event has not been completely replayed, so
      // we report the number of the previuos event.
      return string("Completed event: ") +
             to_string(
                 static_cast<ReplayTask*>(t)->current_trace_frame().time() - 1);
    });

static SimpleDebuggerExtensionCommand when_ticks(
    "when-ticks", "Print the current rr tick count for the current thread.",
    [](GdbServer&, Task* t, const vector<string>&) {
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }
      return string("Current tick: ") + to_string(t->tick_count());
    });

static SimpleDebuggerExtensionCommand when_tid(
    "when-tid", "Print the real tid for the current thread.",
    [](GdbServer&, Task* t, const vector<string>&) {
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }
      return string("Current tid: ") + to_string(t->tid);
    });

static SimpleDebuggerExtensionCommand info_recording(
    "info recording",
    "Print the path of the recording RR is"
    " currently replaying.",
    [](GdbServer&, Task* t, const vector<string>&) {
      auto task = static_cast<ReplayTask*>(t);
      auto trace_dir = task->session().as_replay()->trace_reader().dir();

      return string("Path of recording: \"") + json_escape(trace_dir) + string("\"");
    });

static SimpleDebuggerExtensionCommand when_end(
    "when-end", "Print the number of the last rr event in the recording.",
    [](GdbServer&, Task* t, const vector<string>&) {
      auto task = static_cast<ReplayTask*>(t);
      auto seek_reader(task->session().as_replay()->trace_reader());
      FrameTime time;
      for (;;) {
        auto result = seek_reader.read_task_event(&time);
        if (result.type() == TraceTaskEvent::Type::NONE) {
          break;
        }
      }
      return string("Event at end of recording: ") + to_string(time);
    });

static std::vector<ReplayTimeline::Mark> back_stack;
static ReplayTimeline::Mark current_history_cp;
static std::vector<ReplayTimeline::Mark> forward_stack;
static SimpleDebuggerExtensionCommand rr_history_push(
    "rr-history-push", "Push an entry into the rr history.",
    [](GdbServer& gdb_server, Task* t, const vector<string>&) {
      if (!gdb_server.timeline()) {
        return string("Command requires a full debugging session.");
      }
      if (!t->session().is_replaying()) {
        // Don't create new history state inside a diversion
        return string();
      }
      if (current_history_cp) {
        back_stack.push_back(current_history_cp);
      }
      current_history_cp = gdb_server.timeline()->mark();
      forward_stack.clear();
      return string();
    });
static SimpleDebuggerExtensionCommand back(
    "back", "Go back one entry in the rr history.",
    [](GdbServer& gdb_server, Task* t, const vector<string>&) {
      if (!gdb_server.timeline()) {
        return string("Command requires a full debugging session.");
      }
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }
      if (back_stack.size() == 0) {
        return string("Can't go back. No more history entries.");
      }
      forward_stack.push_back(current_history_cp);
      current_history_cp = back_stack.back();
      back_stack.pop_back();
      gdb_server.timeline()->seek_to_mark(current_history_cp);
      return string();
    });
static SimpleDebuggerExtensionCommand forward(
    "forward", "Go forward one entry in the rr history.",
    [](GdbServer& gdb_server, Task* t, const vector<string>&) {
      if (!gdb_server.timeline()) {
        return string("Command requires a full debugging session.");
      }
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }
      if (forward_stack.size() == 0) {
        return string("Can't go forward. No more history entries.");
      }
      back_stack.push_back(current_history_cp);
      current_history_cp = forward_stack.back();
      forward_stack.pop_back();
      gdb_server.timeline()->seek_to_mark(current_history_cp);
      return string();
    });
static RefreshDebuggerExtensionCommand seek(
    "seek", "Seek to a given rr event.",
    [](GdbServer& gdb_server, Task* t, const vector<string>& args) {
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }
      if (args.size() == 0) {
        return string("Seek argument expected");
      }
      if (args.size() > 1) {
        return string("Additional parameters not supported");
      }
      char* end;
      long long time = strtoll(args[0].c_str(), &end, 10);
      if (args[0].empty() || *end || time <= 0) {
        return string("Invalid event number: ") + args[0];
      }
      gdb_server.timeline()->seek_to_event(FrameTime(time));
      gdb_server.expect_phantom_continue();
      return string("Seeked to event ") +
        to_string(gdb_server.timeline()->mark().time());
});

// Get |t|'s value of the DWARF register |reg|. This only knows the general
// purpose registers and the pc, and returns false for others.
static bool task_dwarf_register(Task* t, uint32_t reg, uint64_t* value) {
  static const GdbServerRegister x64_registers[] = {
    DREG_RAX, DREG_RDX, DREG_RCX, DREG_RBX, DREG_RSI, DREG_RDI,
    DREG_RBP, DREG_RSP, DREG_R8,  DREG_R9,  DREG_R10, DREG_R11,
    DREG_R12, DREG_R13, DREG_R14, DREG_R15, DREG_RIP
  };
  GdbServerRegister which;
  switch (t->arch()) {
    case x86_64:
      if (reg >= sizeof(x64_registers) / sizeof(x64_registers[0])) {
        return false;
      }
      which = x64_registers[reg];
      break;
    case x86:
      // The DWARF numbers are gdb's.
      if (reg > DREG_EIP) {
        return false;
      }
      which = GdbServerRegister(reg);
      break;
    case aarch64:
      if (reg > DREG_PC) {
        return false;
      }
      which = GdbServerRegister(reg);
      break;
    default:
      return false;
  }
  uint8_t buf[Registers::MAX_SIZE];
  bool defined = false;
  size_t size = t->regs().read_register(buf, which, &defined);
  if (!defined || size > sizeof(*value)) {
    return false;
  }
  *value = 0;
  memcpy(value, buf, size);
  return true;
}

// Read a word of |t|'s memory. All threads have their preload_thread_locals at
// the same address, and the memory there belongs to whichever thread ran last,
// so read those from |t|'s own copy.
static bool read_task_word(Task* t, remote_ptr<void> addr, uint64_t* value) {
  size_t size = word_size(t->arch());
  *value = 0;
  remote_ptr<void> locals = AddressSpace::preload_thread_locals_start();
  if (addr >= locals && addr + size <= locals + PRELOAD_THREAD_LOCALS_SIZE &&
      t->vm()->has_mapping(locals) &&
      (t->vm()->mapping_flags_of(locals) &
       AddressSpace::Mapping::IS_THREAD_LOCALS)) {
    memcpy(value, t->fetch_preload_thread_locals() + (addr - locals), size);
    return true;
  }
  bool ok = true;
  t->read_bytes_helper(addr, size, value, &ok);
  return ok;
}

static bool parse_number(const string& str, uint64_t* value) {
  char* end;
  errno = 0;
  *value = strtoull(str.c_str(), &end, 0);
  return !str.empty() && !*end && !errno;
}

static SimpleDebuggerExtensionCommand patch_stub_caller(
    "rr-patch-stub-caller",
    "For debuggers' unwinders: describe the extended jump patch (syscall\n"
    "patch stub) that a frame of the thread is in, and its caller frame.\n"
    "Arguments: the frame's pc, then the frame's values of DWARF registers\n"
    "as NUMBER=VALUE; the others are the thread's. Without arguments, the\n"
    "thread's innermost frame. Prints nothing if the pc isn't in a stub the\n"
    "recording describes. Otherwise prints name=NAME start=ADDR end=ADDR\n"
    "patch_start=ADDR patch_end=ADDR, then NUMBER=VALUE for each DWARF\n"
    "register whose value in the caller frame differs from the frame's\n"
    "(always the pc and the stack pointer, which is also the frame's CFA).",
    [](GdbServer& gdb_server, Task* t, const vector<string>& args) {
      gdb_server.set_debugger_unwinds_patch_stubs();
      SupportedArch arch = t->arch();
      uint32_t pc_reg = dwarf_pc_register(arch);
      uint32_t sp_reg = dwarf_sp_register(arch);
      map<uint32_t, uint64_t> frame;
      uint64_t pc = t->ip().register_value();
      if (!args.empty() && !parse_number(args[0], &pc)) {
        return string("error: invalid pc ") + args[0];
      }
      for (size_t i = 1; i < args.size(); ++i) {
        size_t eq = args[i].find('=');
        uint64_t reg, value;
        if (eq == string::npos || !parse_number(args[i].substr(0, eq), &reg) ||
            !parse_number(args[i].substr(eq + 1), &value)) {
          return string("error: expected NUMBER=VALUE, got ") + args[i];
        }
        frame[reg] = value;
      }
      frame[pc_reg] = pc;
      const PatchStub* stub =
          t->vm()->patch_stub_containing(remote_ptr<void>(pc));
      if (!stub) {
        return string();
      }
      // In the thread's innermost frame, registers that the request doesn't
      // give have the thread's values. In other frames they're unknown.
      bool innermost = pc == t->ip().register_value() &&
          (!frame.count(sp_reg) || frame[sp_reg] == t->regs().sp().as_int());
      auto frame_register = [&](uint32_t reg, uint64_t* value) {
        auto it = frame.find(reg);
        if (it != frame.end()) {
          *value = it->second;
          return true;
        }
        return innermost && task_dwarf_register(t, reg, value);
      };
      auto read_word = [t](remote_ptr<void> addr, uint64_t* value) {
        return read_task_word(t, addr, value);
      };
      map<uint32_t, uint64_t> caller;
      string error = patch_stub_caller_registers(
          *stub, arch, remote_code_ptr(pc), frame_register, read_word,
          &caller);
      if (!error.empty()) {
        return error;
      }
      stringstream ss;
      ss << hex << "name=rr_extended_jump_patch start=0x"
         << stub->start.as_int() << " end=0x"
         << (stub->start + stub->size).as_int() << " patch_start=0x"
         << stub->patch_addr.as_int() << " patch_end=0x"
         << stub->return_addr.as_int();
      for (auto& it : caller) {
        ss << dec << " " << it.first << "=0x" << hex << it.second;
      }
      return ss.str();
    });

static int gNextCheckpointId = 0;

string invoke_checkpoint(GdbServer& gdb_server, Task*,
                         const vector<string>& args) {
  if (!gdb_server.timeline()) {
    return string("Command requires a full debugging session.");
  }
  const string& where = args[0];
  if (gdb_server.in_debuggee_end_state) {
    return string("The program is not being run.");
  }
  int checkpoint_id = ++gNextCheckpointId;
  GdbServer::Checkpoint::Explicit e;
  if (gdb_server.timeline()->can_add_checkpoint()) {
    e = GdbServer::Checkpoint::EXPLICIT;
  } else {
    e = GdbServer::Checkpoint::NOT_EXPLICIT;
  }
  gdb_server.checkpoints[checkpoint_id] = GdbServer::Checkpoint(
      *gdb_server.timeline(), gdb_server.last_continue_task, e, where);
  return string("Checkpoint ") + to_string(checkpoint_id) + " at " + where;
}
static SimpleDebuggerExtensionCommand checkpoint(
  "checkpoint",
  "create a checkpoint representing a point in the execution\n"
  "use the 'restart' command to return to the checkpoint",
  invoke_checkpoint);

string invoke_delete_checkpoint(GdbServer& gdb_server, Task*,
                                const vector<string>& args) {
  if (args.size() < 1) {
    return "'delete checkpoint' requires an argument";
  }
  if (!gdb_server.timeline()) {
    return string("Command requires a full debugging session.");
  }
  char* endptr;
  long id = strtol(args[0].c_str(), &endptr, 10);
  if (*endptr) {
    return string("Invalid checkpoint number ") + args[0] + ".";
  }
  auto it = gdb_server.checkpoints.find(id);
  if (it != gdb_server.checkpoints.end()) {
    if (it->second.is_explicit == GdbServer::Checkpoint::EXPLICIT) {
      gdb_server.timeline()->remove_explicit_checkpoint(it->second.mark);
    }
    gdb_server.checkpoints.erase(it);
    return string("Deleted checkpoint ") + to_string(id) + ".";
  } else {
    return string("No checkpoint number ") + to_string(id) + ".";
  }
}
static SimpleDebuggerExtensionCommand delete_checkpoint(
  "delete checkpoint",
  "remove a checkpoint created with the 'checkpoint' command",
  invoke_delete_checkpoint);

string invoke_info_checkpoints(GdbServer& gdb_server, Task*,
                               const vector<string>&) {
  if (gdb_server.checkpoints.size() == 0) {
    return "No checkpoints.";
  }
  string out = "ID\tWhen\tWhere";
  for (auto& c : gdb_server.checkpoints) {
    out += string("\n") + to_string(c.first) + "\t" +
           to_string(c.second.mark.time()) + "\t" + c.second.where;
  }
  return out;
}
static SimpleDebuggerExtensionCommand info_checkpoints(
  "info checkpoints",
  "list all checkpoints created with the 'checkpoint' command",
  invoke_info_checkpoints);

void DebuggerExtensionCommand::init_auto_args() {
  static __attribute__((unused)) int dummy = []() {
    checkpoint.add_auto_arg("rr-where");
    return 0;
  }();
}

} // namespace rr
