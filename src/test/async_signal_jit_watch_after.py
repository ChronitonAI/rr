import re
from util import *

# Replay finds async_signal_jit's first SIGBUS with a hardware breakpoint on
# the JIT instruction. After the signal, gdb inserts hardware watchpoints into
# all of x86's debug registers (one on aarch64, where rr then writes every
# breakpoint and watchpoint slot), on bytes of the JIT page that aren't
# written. Replay then finds the second SIGBUS with no debug register free.
cont()
expect_signal_stop('SIGBUS')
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
    failed('could not insert the watchpoints after the signal')
cont()
expect_gdb('exited normally')
ok()
