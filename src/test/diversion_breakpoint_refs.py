import re
from util import *

bp = breakpoint_at_function('breakpoint')
cont()
expect_breakpoint_stop(bp)
expect_gdb(r'\(rr\) ')
call_bp = breakpoint_at_function('stop_in_call')
expect_gdb(r'\(rr\) ')

send_gdb('set breakpoint always-inserted on')
expect_gdb(r'\(rr\) ')
send_gdb('call stop_in_call()')
expect_gdb('The program being debugged stopped while in a function called from GDB')
expect_gdb(r'\(rr\) ')

# With always-inserted on, gdb sets a breakpoint again to change its
# condition, and removes it once when it is deleted. The deleted breakpoint
# must then not stop a function called from gdb.
print_bp = breakpoint_at_function('print_in_call')
expect_gdb(r'\(rr\) ')
send_gdb('condition %d 1' % print_bp)
expect_gdb(r'\(rr\) ')
send_gdb('delete %d' % print_bp)
expect_gdb(r'\(rr\) ')
send_gdb('call print_in_call()')
if expect_list([re.compile(r'print_in_call done'),
                re.compile(r'received signal|signaled while in a function')]) != 0:
    failed('stopped at deleted breakpoint')
expect_gdb(r'\(rr\) ')

# A breakpoint in memory that only the diversion has unmapped is refused.
send_gdb('call unmap_page()')
expect_gdb(r'\(rr\) ')
send_gdb('break *page')
expect_gdb(r'Breakpoint (\d+) at')
page_bp = int(last_match().group(1))
if expect_list([re.compile(r'Cannot insert breakpoint %d' % page_bp),
                re.compile(r'Remote connection closed|'
                           r'Remote communication error')]) != 0:
    failed('rr failed on breakpoint in unmapped memory')
expect_gdb(r'\(rr\) ')
send_gdb('delete %d' % page_bp)
expect_gdb(r'\(rr\) ')

cont()
expect_rr('stop_in_call done')
expect_gdb(r'\(rr\) ')
send_gdb('delete %d %d' % (bp, call_bp))
expect_gdb(r'\(rr\) ')
cont()
expect_rr('EXIT-SUCCESS')
expect_gdb('exited normally')
ok()
