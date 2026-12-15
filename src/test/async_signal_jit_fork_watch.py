import re
from util import *

# gdb inserts hardware watchpoints into all of x86's debug registers before
# async_signal_jit_fork forks. The forked child gets none of its parent's debug
# registers, so replay can use one to find the child's SIGBUS in the JIT code.
if get_exe_arch() == 'aarch64':
    skipped('this test fills the x86 debug registers; not verified on aarch64')

bp = breakpoint_at_function('before_fork')
cont()
expect_breakpoint_stop(bp)
for i in range(4):
    watchpoint_at_address('(char*)code_page + %d' % (64 + 8 * i), 1)
    expect_gdb(r'\(rr\) ')
cont()
if expect_list([re.compile('Could not insert'),
                re.compile('exited normally')]) == 0:
    failed('could not insert the watchpoints')
ok()
