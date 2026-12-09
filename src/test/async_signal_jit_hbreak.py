import re
from util import *

# Replay finds async_signal_jit's SIGBUS with a hardware breakpoint on the
# JIT instruction. A gdb hardware breakpoint set after that must be
# inserted and hit.
send_gdb('c')
expect_gdb('received signal SIGBUS')
send_gdb('hbreak on_bus')
expect_gdb('Hardware assisted breakpoint 1')
send_gdb('c')
if expect_list([re.compile('Cannot insert'),
                re.compile('Breakpoint 1, on_bus')]) == 0:
    failed('could not insert the hardware breakpoint')
ok()
