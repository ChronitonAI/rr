from util import *

breakpoint = breakpoint_at_function('breakpoint')
cont()
expect_gdb('Breakpoint %d' % breakpoint)

# The reader thread is blocked in read(), in syscallbuf code or in an
# extended jump patch. Either way, bt must reach reader().
select_thread(2)
backtrace()
expect_gdb(' reader')
expect_gdb(r'\(rr\)')

# Leave the innermost frame. The read completes when the main thread writes.
send_gdb('finish')
expect_gdb('Run till exit')
expect_gdb(r'\(rr\)')
backtrace()
expect_gdb(' reader')

ok()
