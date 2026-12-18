from util import *

send_gdb('break breakpoint')
expect_gdb('Breakpoint 1')
send_gdb('c')
expect_gdb('Breakpoint 1')

# The reader thread is blocked in its read(). With the syscallbuf, it's in an
# extended jump patch, which rr's gdb unwinder unwinds.
send_gdb('thread 2')
expect_gdb(r'\(rr\)')
send_gdb('bt')
expect_gdb('in reader')
expect_gdb(r'\(rr\)')

# finish returns where the extended jump patch returns to.
send_gdb('finish')
expect_gdb('Run till exit')
expect_gdb(r'\(rr\)')
send_gdb('bt')
expect_gdb('in reader')
expect_gdb(r'\(rr\)')

ok()
