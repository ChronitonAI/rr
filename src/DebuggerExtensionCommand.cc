/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "DebuggerExtensionCommand.h"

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

static string describe_watchpoint_limit(ReplayTimeline& timeline,
                                        AddressSpace& vm) {
  ReplaySession& session = timeline.current_session();
  ReplayTask* t = static_cast<ReplayTask*>(*vm.task_set().begin());
  DebugRegCapacity capacity = t->debug_reg_capacity();
  DebugRegCapacity budget = timeline.watchpoint_budget(t);
  bool need = session.needs_own_debug_register(vm);
  bool recorded = session.own_debug_register_needs_recorded();
  string first_need;
  auto recorded_need = session.recorded_own_debug_register_need(vm);
  if (recorded_need) {
    first_need =
        " (first at event " + to_string(recorded_need->first_need) + ")";
  }

  bool all = timeline.watchpoint_limit() == ReplayTimeline::WATCHPOINT_LIMIT_ALL;

  stringstream out;
  out << "Watchpoint limit: " << (all ? "all" : "auto") << ". ";
  if (capacity.shared) {
    out << "Watchpoints and hardware breakpoints in this process can use ";
    if (all && need) {
      out << "all " << capacity.shared << " debug registers; when they do, rr "
          << (first_need.empty() ? "may single-step" : "single-steps")
          << " to asynchronous events in writable or shared code in this "
             "process"
          << first_need << ".";
    } else if (budget.shared < capacity.shared) {
      out << budget.shared << " of the " << capacity.shared
          << " debug registers; rr "
          << (first_need.empty() ? "may need" : "needs") << " the "
          << capacity.shared
          << "th to replay asynchronous events in writable or shared code"
          << first_need << ".";
      if (!recorded) {
        out << " This recording does not say whether rr needs one (it was"
               " made by an older or different rr), so rr keeps one.";
      }
    } else {
      out << "all " << capacity.shared << " debug registers.";
    }
  } else {
    out << "Watchpoints in this process can use all " << capacity.data
        << " watchpoint registers; hardware breakpoints can use all "
        << capacity.exec << " breakpoint registers";
    if (need) {
      out << "; once a watchpoint or hardware breakpoint has been set in "
             "this process, rr may single-step to asynchronous events in "
             "writable or shared code"
          << first_need;
    }
    out << ".";
  }
  uint64_t fallbacks = session.step_to_target_fallbacks();
  out << "\nSince replay started, rr has single-stepped to asynchronous-event "
         "targets "
      << fallbacks << (fallbacks == 1 ? " time" : " times")
      << " because no debug register was free.";
  return out.str();
}

static string invoke_watchpoint_limit(GdbServer& gdb_server, Task* t,
                                      const vector<string>& args) {
  ReplayTimeline* timeline = gdb_server.timeline();
  if (!timeline) {
    return string("Command requires a full debugging session.");
  }
  string note;
  if (args.size() == 1 && args[0] == "auto") {
    // The debugger may keep watchpoints set while stopped (LLDB does).
    ReplayTimeline::WatchpointLimitConflict conflict;
    if (!timeline->watchpoints_fit_limit(
            t, ReplayTimeline::WATCHPOINT_LIMIT_AUTO, &conflict)) {
      stringstream out;
      out << "The watchpoints and hardware breakpoints that are set ("
          << conflict.watchpoints << ") need "
          << conflict.cost.exec + conflict.cost.data
          << " debug registers, but auto lets them use "
          << conflict.budget.shared
          << ". Delete some before setting the limit to auto.";
      return out.str();
    }
    timeline->set_watchpoint_limit(ReplayTimeline::WATCHPOINT_LIMIT_AUTO);
  } else if (args.size() == 1 && args[0] == "all") {
    if (timeline->watchpoint_limit() != ReplayTimeline::WATCHPOINT_LIMIT_ALL) {
      timeline->set_watchpoint_limit(ReplayTimeline::WATCHPOINT_LIMIT_ALL);
      note = "\nWatchpoints refused earlier are not retried by LLDB; set "
             "them again.";
    }
  } else if (!args.empty()) {
    return string("Usage: rr-watchpoint-limit [auto|all]");
  }
  // In a diversion, describe the replay's address space.
  AddressSpace* vm =
      timeline->current_session().find_address_space(t->vm()->uid());
  if (!vm) {
    return string("This process is not part of the recording.") + note;
  }
  return describe_watchpoint_limit(*timeline, *vm) + note;
}
static SimpleDebuggerExtensionCommand watchpoint_limit(
  "rr-watchpoint-limit",
  "Show or set how many debug registers watchpoints may use.\n"
  "Watchpoints and hardware breakpoints use the CPU's debug registers.\n"
  "rr needs one of them to replay asynchronous events in code that\n"
  "the program writes or shares, such as JIT code.\n"
  "auto (default): the registers rr does not need itself in this process;\n"
  "more are refused.\n"
  "all: every register; rr then single-steps to its own targets in JIT\n"
  "code, which can be slow.",
  invoke_watchpoint_limit);

void DebuggerExtensionCommand::init_auto_args() {
  static __attribute__((unused)) int dummy = []() {
    checkpoint.add_auto_arg("rr-where");
    return 0;
  }();
}

} // namespace rr
