from util import *
import re

# Single-step through syscall() and back. The patched syscall instruction
# jumps to an extended jump patch, but the debugger should only ever see the
# code of syscall() (as it was before it was patched) and main.
def symbol_at_pc():
    send_debugger('info symbol $pc', 'image lookup -a $pc')
    if debugger_type == 'GDB':
        i = expect_list([re.compile(r'No symbol matches'),
                         re.compile(r'([\w@.]+)( \+ \d+)? in section')])
    else:
        i = expect_list([re.compile(r'\(rr\)'),
                         re.compile(r'Summary: [^`]*`([\w@.]+)')])
    if i == 0:
        failed('pc is in unknown code')
    name = last_match().group(1)
    expect_debugger(r'\(rr\)')
    return name

def step(command, lldb_command):
    send_debugger(command, lldb_command)
    if debugger_type == 'LLDB':
        expect_debugger('stop reason = ')
    expect_debugger(r'\(rr\)')
    return symbol_at_pc()

# Where the steps may stop on the way: syscall(), its PLT entry, and on i386
# the vDSO's __kernel_vsyscall, which syscall() calls.
in_call = ['syscall', 'syscall@plt', '__kernel_vsyscall']

def step_through_syscall(command, lldb_command, end):
    for i in range(80):
        name = step(command, lldb_command)
        if name == end:
            return i
        if name not in in_call:
            failed('stepped into %s' % name)
        backtrace()
        expect_debugger('[ `]main')
        expect_debugger(r'\(rr\)')
    failed('never got back to %s' % end)

breakpoint = breakpoint_at_function('breakpoint')
cont()
expect_breakpoint_stop(breakpoint)
breakpoint = breakpoint_at_function('syscall')
for syscall_name in ['getpid', 'getpgid']:
    cont()
    expect_breakpoint_stop(breakpoint)
    expect_debugger(r'\(rr\)')
    steps = step_through_syscall('stepi', 'thread step-inst', 'main')
    if debugger_type == 'GDB':
        # And back to where syscall() was called, and forward again, with
        # the steps replayed, stopping at the same instructions.
        back = step_through_syscall('reverse-stepi', None, 'main')
        again = step_through_syscall('stepi', None, 'main')
        if back != again or back <= steps:
            failed('%d steps through syscall(%s), %d back, %d again' %
                   (steps, syscall_name, back, again))

ok()
