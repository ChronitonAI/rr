from util import *
import re

# Frame 0 of a thread in an extended jump patch must be the patched function,
# with the rest of the stack below it.
def expect_unwinds_to(function):
    backtrace()
    if expect_list([re.compile(r'#0 [^\n]*\?\?|frame #0: 0x[0-9a-f]+\s*\n'),
                    re.compile(r'[ `]%s\b' % function)]) == 0:
        failed('frame 0 is unknown')
    expect_debugger(r'\(rr\)')

breakpoint = breakpoint_at_function('breakpoint')
breakpoint2 = breakpoint_at_function('breakpoint2')
cont()
expect_breakpoint_stop(breakpoint)

# The reader thread is blocked in read(): with the syscallbuf, in an extended
# jump patch, which rr shows at the patched syscall instruction instead.
select_thread(2)
expect_unwinds_to('reader')
if debugger_type == 'GDB' and get_exe_arch() == 'i386:x86-64':
    # The patched code shows its original instructions: the syscall
    # instruction, then glibc's check of the result.
    send_gdb('x/2i $pc-2')
    expect_gdb('syscall')
    expect_gdb('cmp')
    expect_gdb(r'\(rr\)')

# SIGUSR1 interrupts the read() in the extended jump patch.
cont()
if debugger_type == 'GDB':
    expect_signal_stop('SIGUSR1')
else:
    # LLDB reads rr's (gdb's) signal numbers as Linux ones.
    expect_debugger('stop reason = signal')
expect_unwinds_to('reader')

# The reader is blocked in read() again.
cont()
expect_breakpoint_stop(breakpoint2)
select_thread(2)
expect_unwinds_to('reader')

# Leave read(). It completes when the main thread writes.
send_debugger('finish', 'thread step-out')
if debugger_type == 'GDB':
    expect_debugger('Run till exit')
else:
    expect_debugger('stop reason = step out')
expect_debugger(r'\(rr\)')
expect_unwinds_to('reader')

if debugger_type == 'GDB':
    # Back to where the reader thread was blocked in read().
    send_gdb('reverse-continue')
    expect_breakpoint_stop(breakpoint2)
    expect_gdb(r'\(rr\)')
    send_gdb('thread apply all bt')
    if expect_list([re.compile(r'#0 [^\n]*\?\?'),
                    re.compile(r'[ `]reader\b')]) == 0:
        failed('frame 0 is unknown after reverse-continue')
    expect_gdb(r'\(rr\)')

ok()
