from util import *

breakpoint = breakpoint_at_function('breakpoint')
cont()
expect_breakpoint_stop(breakpoint)

# The reader thread is blocked in read(). With the syscallbuf, a thread can be
# in an extended jump patch here (it is with the syscallbuf redesign), which rr
# describes to the debugger as part of librrpreload.
select_thread(2)
backtrace()
expect_debugger('[ `]reader')
expect_debugger(r'\(rr\)')

# Leave the patch. The read completes when the main thread writes.
send_debugger('finish', 'thread step-out')
if debugger_type == 'GDB':
    expect_debugger('Run till exit')
else:
    expect_debugger('stop reason = step out')
expect_debugger(r'\(rr\)')
backtrace()
expect_debugger('[ `]reader')

ok()
