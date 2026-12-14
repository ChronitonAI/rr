import re
from util import *

# async_signal_jit_fork's parent doesn't need a debug register for rr's
# breakpoint, so its watchpoints can use all four. It sets them before it
# forks. Its child then takes SIGBUSes in JIT code, where rr's breakpoint needs
# a debug register. The child gets none of its parent's debug registers, so rr
# doesn't single-step to the SIGBUSes.
if get_exe_arch() == 'aarch64':
    skipped('this test fills the x86 debug registers')

all4 = ('Watchpoints and hardware breakpoints in this process can use all 4 '
        'debug registers.')
bp = breakpoint_at_function('before_fork')
cont()
expect_breakpoint_stop(bp)
send_gdb('delete %d' % bp)
if watchpoint_limit() != (all4, 0):
    failed('unexpected limit before the fork')
code_page = address_of('code_page')
for i in range(4):
    watchpoint_at_address(code_page + 64 + 8 * i, 1)
    expect_gdb(r'\(rr\) ')
bp = breakpoint_at_function('after_child')
cont()
if expect_list([re.compile('Could not insert'),
                re.compile(r'Breakpoint %d, after_child' % bp)]) == 0:
    failed('could not insert the watchpoints')
if watchpoint_limit() != (all4, 0):
    failed('rr single-stepped to the SIGBUSes in the child')
cont()
expect_gdb('exited normally')
ok()
