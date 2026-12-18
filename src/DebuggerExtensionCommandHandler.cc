/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "DebuggerExtensionCommandHandler.h"
#include "DebuggerExtensionCommand.h"
#include "log.h"

#include <sstream>
#include <vector>

using namespace std;

namespace rr {

// HashMap would be better here but the unordered_map API is annoying
// and linear search is fine.
static vector<DebuggerExtensionCommand*>* debugger_command_list;

static void print_python_string_array(ostream& out, const std::vector<std::string>& strs) {
  out << "[";
  for (size_t i = 0; i < strs.size(); i++) {
    if (i > 0) {
      out << ", ";
    }
    out << "'" << strs[i] << "'";
  }
  out << "]";
}

static void gdb_macro_binding(ostream& out, const DebuggerExtensionCommand& cmd) {
  out << "python " << cmd.macro_name() << "('" << cmd.name() << "', ";
  print_python_string_array(out, cmd.auto_args());
  out << ")\n";
  if (!cmd.docs().empty()) {
    out << "document " << cmd.name() << "\n" << cmd.docs() << "\nend\n";
  }
}

static const char shared_python[] = R"Delimiter(
def hex_unescape(string):
    str_len = len(string)
    if str_len % 2: # check for unexpected string length
        return ""
    result = bytearray()
    try:
        pos = 0
        while pos < str_len:
            hex_char = string[pos:pos+2]
            result.append(int(hex_char, 16))
            pos += 2
    except: # check for unexpected string value
        return ""
    return result.decode('utf-8')

def hex_escape(string):
    result = ""
    for curr_char in string.encode('utf-8'):
        if isinstance(curr_char, str):
            curr_char = ord(curr_char)
        result += format(curr_char, '02x')
    return result
)Delimiter";

string DebuggerExtensionCommandHandler::gdb_macros() {
  DebuggerExtensionCommand::init_auto_args();
  stringstream ss;
  ss << R"Delimiter(set python print-stack full
python
import re
)Delimiter"
    << shared_python
    << R"Delimiter(
class RRWhere(gdb.Command):
    """Helper to get the location for checkpoints/history. Used by auto-args"""
    def __init__(self):
        gdb.Command.__init__(self, 'rr-where',
                             gdb.COMMAND_USER, gdb.COMPLETE_NONE, False)

    def invoke(self, arg, from_tty):
#Get the symbol name from 'frame 0' in the format:
# '#0  0x00007f9d81a04c46 in _dl_start (arg=0x7ffee1f1c740) at rtld.c:356
# 356 in rtld.c'
        try:
            rv = gdb.execute('frame 0', to_string=True)
        except:
            rv = "???" # This may occurs if we're not running
        m = re.match(r"#0\w*(.*)", rv);
        if m:
            rv = m.group(1)
        else:
            rv = rv + "???"
        gdb.write(rv)

RRWhere()

class RRDenied(gdb.Command):
    """Helper to prevent use of breaking commands. Used by auto-args"""
    def __init__(self):
        gdb.Command.__init__(self, 'rr-denied',
                             gdb.COMMAND_USER, gdb.COMPLETE_NONE, False)

    def invoke(self, arg, from_tty):
        raise gdb.GdbError("Execution of '" + arg + "' is not possible in recorded executions.")

RRDenied()

class RRCmd(gdb.Command):
    def __init__(self, name, auto_args):
        gdb.Command.__init__(self, name,
                             gdb.COMMAND_USER, gdb.COMPLETE_NONE, False)
        self.cmd_name = name
        self.auto_args = auto_args

    def invoke(self, arg, from_tty):
        args = gdb.string_to_argv(arg)
        self.rr_cmd(args)

    def rr_cmd(self, args):
        # Ensure gdb tells rr its current thread
        curr_thread = gdb.selected_thread()
        cmd_prefix = ("maint packet qRRCmd:%s:%d"%
            (self.cmd_name, -1 if curr_thread is None else curr_thread.ptid[1]))
        arg_strs = []
        for auto_arg in self.auto_args:
            arg_strs.append(":" + hex_escape(gdb.execute(auto_arg, to_string=True)))
        for arg in args:
            arg_strs.append(":" + hex_escape(arg))
        rv = gdb.execute(cmd_prefix + ''.join(arg_strs), to_string=True);
        # Under gdb's MI interpreter the captured output is MI-escaped
        # (received: \"...\"), so allow backslashes around the quotes.
        rv_match = re.search(r'received: \\*"([^"\\]*)\\*"', rv, re.MULTILINE);
        if not rv_match:
            gdb.write("Response error: " + rv)
            return
        response = hex_unescape(rv_match.group(1))
        if response != '\n':
            gdb.write(response)

class RRRefreshCmd(RRCmd):
    def __init__(self, name, auto_args):
        RRCmd.__init__(self, name, auto_args)

    def invoke(self, arg, from_tty):
        args = gdb.string_to_argv(arg)
        self.rr_cmd(args)
        gdb.execute("continue", to_string=True)

def history_push(p):
    # ensure any output (e.g. produced by breakpoint commands running during our
    # processing, that were triggered by the stop we've been notified for)
    # is echoed as normal.
    gdb.execute("rr-history-push")

rr_suppress_run_hook = False

class RRHookRun(gdb.Command):
    def __init__(self):
        gdb.Command.__init__(self, 'rr-hook-run',
                             gdb.COMMAND_USER, gdb.COMPLETE_NONE, False)
        
    def invoke(self, arg, from_tty):  
      thread = int(gdb.parse_and_eval("$_thread"))
      if thread != 0 and not rr_suppress_run_hook:
        gdb.execute("stepi")
     
class RRSetSuppressRunHook(gdb.Command):
    def __init__(self):
        gdb.Command.__init__(self, 'rr-set-suppress-run-hook',
                             gdb.COMMAND_USER, gdb.COMPLETE_NONE, False)
        
    def invoke(self, arg, from_tty):
      rr_suppress_run_hook = arg == '1'

RRHookRun()
RRSetSuppressRunHook()

def rr_query(cmd_name, args):
    """Send rr the command cmd_name with args for the selected thread and
    return rr's response. This uses 'maint packet' like RRCmd, because
    gdb.RemoteTargetConnection.send_packet switches threads, which unwinders
    must not do."""
    thread = gdb.selected_thread()
    packet = ("maint packet qRRCmd:%s:%d" %
        (cmd_name, -1 if thread is None else thread.ptid[1]))
    for arg in args:
        packet += ":" + hex_escape(arg)
    rv = gdb.execute(packet, to_string=True)
    rv_match = re.search(r'received: \\*"([^"\\]*)\\*"', rv, re.MULTILINE)
    if not rv_match:
        return ''
    return hex_unescape(rv_match.group(1)).strip()

try:
    from gdb.unwinder import Unwinder as RRUnwinder
    from gdb.unwinder import register_unwinder as rr_register_unwinder
except ImportError:
    RRUnwinder = None

class RRFrameId(object):
    def __init__(self, sp, pc):
        self.sp = sp
        self.pc = pc

rr_pc_registers = {'i386:x86-64': 'rip', 'i386': 'eip', 'aarch64': 'pc'}
rr_sp_registers = {'i386:x86-64': 'rsp', 'i386': 'esp', 'aarch64': 'sp'}
# The general registers, for gdb versions without gdb.Architecture.registers.
rr_general_registers = {
    'i386:x86-64': ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp'] +
        ['r%d' % i for i in range(8, 16)] + ['rip', 'eflags'],
    'i386': ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi', 'eip',
             'eflags'],
    'aarch64': ['x%d' % i for i in range(31)] + ['sp', 'pc', 'cpsr'],
}

if RRUnwinder is not None:
    class RRPatchStubUnwinder(RRUnwinder):
        """Unwinds frames in rr's extended jump patches, the code that patched
        syscalls jump to, which has no unwind info. rr computes their caller
        frame: the patched code, with the registers of the patch site."""

        def __init__(self):
            RRUnwinder.__init__(self, 'rr-patch-stubs')
            # rr's caller frame (or None) for (thread, pc, sp), until the
            # inferior resumes or its state changes.
            self.callers = {}
            self.raw_registers = {}

        def invalidate(self, *args):
            self.callers.clear()

        def registers(self, arch):
            names = self.raw_registers.get(arch.name())
            if names is None:
                if hasattr(arch, 'registers'):
                    names = [r.name for r in arch.registers('save')]
                else:
                    names = rr_general_registers.get(arch.name(), [])
                self.raw_registers[arch.name()] = names
            return names

        def query(self, pc, sp):
            try:
                response = rr_query('rr-patch-stub-caller',
                                    ['0x%x' % pc, '0x%x' % sp])
                fields = response.split()
                if len(fields) < 2:
                    return None
                regs = dict((name, int(value, 16)) for name, value in
                            (field.split('=') for field in fields[2:]))
                return (int(fields[0], 16), int(fields[1], 16), regs)
            except (gdb.error, ValueError):
                return None

        def __call__(self, pending_frame):
            arch = pending_frame.architecture()
            pc = int(pending_frame.read_register(
                rr_pc_registers.get(arch.name(), 'pc')))
            # Extended jump patches are anonymous memory. Don't ask rr about
            # code gdb has an objfile for.
            progspace = gdb.current_progspace()
            if hasattr(progspace, 'objfile_for_address'):
                if progspace.objfile_for_address(pc) is not None:
                    return None
            elif (progspace.solib_name(pc) is not None or
                  progspace.block_for_pc(pc) is not None):
                return None
            sp = int(pending_frame.read_register(
                rr_sp_registers.get(arch.name(), 'sp')))
            thread = gdb.selected_thread()
            key = (None if thread is None else thread.ptid, pc, sp)
            if key not in self.callers:
                self.callers[key] = self.query(pc, sp)
            caller = self.callers[key]
            if caller is None:
                return None
            stub_addr, caller_sp, regs = caller
            info = pending_frame.create_unwind_info(
                RRFrameId(gdb.Value(caller_sp), gdb.Value(stub_addr)))
            for name in self.registers(arch):
                if name not in regs:
                    info.add_saved_register(name,
                                            pending_frame.read_register(name))
            for name, value in regs.items():
                reg_type = pending_frame.read_register(name).type
                info.add_saved_register(name, gdb.Value(value).cast(reg_type))
            return info

    rr_patch_stub_unwinder = RRPatchStubUnwinder()
    rr_register_unwinder(None, rr_patch_stub_unwinder, replace=True)
    gdb.events.cont.connect(rr_patch_stub_unwinder.invalidate)
    for rr_event in ['memory_changed', 'register_changed', 'new_inferior']:
        if hasattr(gdb.events, rr_event):
            getattr(gdb.events, rr_event).connect(
                rr_patch_stub_unwinder.invalidate)
else:
    rr_patch_stub_unwinder = None

def rr_invalidate_unwinders():
    if rr_patch_stub_unwinder is not None:
        rr_patch_stub_unwinder.invalidate()

#Automatically push an history entry when the program execution stops
#(signal, breakpoint).This is fired before an interactive prompt is shown.
#Disabled for now since it's not fully working.
gdb.events.stop.connect(history_push)

end
)Delimiter";

  if (debugger_command_list) {
    for (auto& it : *debugger_command_list) {
      gdb_macro_binding(ss, *it);
    }
  }

  ss << string(R"Delimiter(
define hookpost-back
python rr_invalidate_unwinders()
maintenance flush register-cache
frame
end

define hookpost-forward
python rr_invalidate_unwinders()
maintenance flush register-cache
frame
end
)Delimiter");

  return ss.str();
}

static void lldb_macro_binding(ostream& def_stream, ostream& call_stream,
                               const string* module_name,
                               const DebuggerExtensionCommand& cmd) {
  string func_name = "rr_command_";
  for (char ch : cmd.name()) {
    if (ch == ' ') {
      // We don't support commands with spaces in LLDB yet
      return;
    }
    if (ch == '-') {
      ch = '_';
    }
    func_name.push_back(ch);
  }
  def_stream << "def " << func_name << "(debugger, command, exe_ctx, result, internal_dict):\n";
  if (!cmd.docs().empty()) {
    def_stream << "    \"\"\"" << cmd.docs() << "\"\"\"\n";
  }
  def_stream << "    cmd_name = '" << cmd.name() << "'\n"
             << "    auto_args = ";
  print_python_string_array(def_stream, cmd.auto_args());
  def_stream << "\n"
             << "    command_impl(debugger, command, exe_ctx, result, cmd_name, auto_args)\n"
             << "\n";
  call_stream << "    debugger.HandleCommand('command script add -f ";
  if (module_name) {
    call_stream << *module_name << ".";
  }
  call_stream << func_name << " " << cmd.name() << "')\n";
}

DebuggerExtensionCommandHandler::LldbCommands
DebuggerExtensionCommandHandler::lldb_python_macros(const string* module_name) {
  DebuggerExtensionCommand::init_auto_args();
  stringstream ss;
  ss << R"Delimiter(import lldb
import re
import shlex
)Delimiter"
     << shared_python
     << R"Delimiter(
def run_command_and_get_output(debugger, command):
    result = lldb.SBCommandReturnObject()
    debugger.GetCommandInterpreter().HandleCommand(command, result)
    assert result.Succeeded()
    return result.GetOutput()

def command_impl(debugger, command, exe_ctx, result, cmd_name, auto_args):
    interpreter = debugger.GetCommandInterpreter()
    args = shlex.split(command)
    # Ensure lldb tells rr its current thread
    curr_thread = exe_ctx.thread
    cmd_prefix = ("process plugin packet send qRRCmd:%s:%d"%
        (cmd_name, -1 if curr_thread is None else curr_thread.GetThreadID()))
    arg_strs = []
    for auto_arg in auto_args:
        arg_strs.append(":" + hex_escape(run_command_and_get_output(debugger, auto_arg)))
    for arg in args:
        arg_strs.append(":" + hex_escape(arg))
    rv = run_command_and_get_output(debugger, cmd_prefix + ''.join(arg_strs));
    rv_match = re.search('response: (.*)$', rv, re.MULTILINE);
    if not rv_match:
        result.SetError(None, "Invalid response: %s" % rv)
        return
    response = hex_unescape(rv_match.group(1))
    result.Print(response.strip())

)Delimiter";

  stringstream call_stream;
  if (debugger_command_list) {
    for (auto& it : *debugger_command_list) {
      lldb_macro_binding(ss, call_stream, module_name, *it);
    }
  }
  LldbCommands cmds;
  cmds.toplevel_definitions = ss.str();
  cmds.run_on_startup = call_stream.str();
  return cmds;
}

/*static*/ DebuggerExtensionCommand* DebuggerExtensionCommandHandler::command_for_name(const string& name) {
  if (!debugger_command_list) {
    return nullptr;
  }
  for (auto& it : *debugger_command_list) {
    if (it->name() == name) {
      return it;
    }
  }
  return nullptr;
}

void DebuggerExtensionCommandHandler::register_command(DebuggerExtensionCommand& cmd) {
  LOG(debug) << "registering command: " << cmd.name();
  if (!debugger_command_list) {
    debugger_command_list = new vector<DebuggerExtensionCommand*>();
  }
  debugger_command_list->push_back(&cmd);
}

// applies the simplest two hex character by byte encoding
static string hex_escape(const string& str) {
  stringstream ss;
  ss << hex;
  const size_t len = str.size();
  const char *data = str.data();
  for (size_t i = 0; i < len; i++) {
    int chr = (uint8_t)data[i];
    if (chr < 16) {
      ss << "0";
    }
    ss << chr;
  }
  return ss.str();
}
// undo the two hex character byte encoding,
// in case of error returns an empty string
static string hex_unescape(const string& str) {
  const size_t len = str.size();
  // check for unexpected string length
  if (len % 2) {
    return "";
  }
  stringstream ss;
  for (size_t i = 0; i < len; i += 2) {
    string substr = str.substr(i, 2);
    const char *hex_str = substr.c_str();
    char *ptr = nullptr;
    ss << (char)strtoul(hex_str, &ptr, 16);
    // check for unexpected character
    if (*ptr) {
      return "";
    }
  }
  return ss.str();
}

/* static */ string DebuggerExtensionCommandHandler::process_command(GdbServer& gdb_server,
                                                       Task* t,
                                                       const GdbRequest::RRCmd& rr_cmd) {
  vector<string> args;
  for (const auto& arg : rr_cmd.args) {
    args.push_back(hex_unescape(arg));
  }

  DebuggerExtensionCommand* cmd = command_for_name(rr_cmd.name);
  if (!cmd) {
    return hex_escape(string() + "Command '" + rr_cmd.name + "' not found.\n");
  }
  LOG(debug) << "invoking command: " << cmd->name();
  Task* target = t->session().find_task(rr_cmd.target_tid);
  
  // perhaps not the best option, but better than a nullptr
  if (target == nullptr) target = t;
  
  string resp = cmd->invoke(gdb_server, target, args);

  if (resp == DebuggerExtensionCommandHandler::cmd_end_diversion()) {
    LOG(debug) << "cmd must run outside of diversion (" << resp << ")";
    return resp;
  }

  LOG(debug) << "cmd response: " << resp;
  return hex_escape(resp + "\n");
}

} // namespace rr
