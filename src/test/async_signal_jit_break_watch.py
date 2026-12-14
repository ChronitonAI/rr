import re
from util import *

# Replay sets the hardware breakpoint on the JIT instruction for
# async_signal_jit's first SIGBUS and stops at gdb's breakpoint on the way.
# There gdb inserts hardware watchpoints into all of x86's debug registers
# (one on aarch64, where rr then writes every breakpoint and watchpoint slot),
# on bytes of the JIT page that aren't written.
breakpoint_at_function('before_jit')
cont()
expect_breakpoint_stop(1)
send_gdb('delete 1')
send_gdb('p/x (unsigned long)code_page')
expect_gdb(r'= (0x[0-9a-f]+)')
code_page = int(last_match().group(1), 16)
watchpoints = 1 if get_exe_arch() == 'aarch64' else 4
for i in range(watchpoints):
    watchpoint_at_address(code_page + 64 + 8 * i, 1)
    expect_gdb(r'\(rr\) ')
cont()
if expect_list([re.compile('Could not insert'),
                re.compile('received signal SIGBUS')]) == 0:
    failed('could not insert the watchpoints at the breakpoint')
cont()
expect_signal_stop('SIGBUS')
cont()
expect_gdb('exited normally')
ok()
