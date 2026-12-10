import re
from util import *

# gdb inserts hardware watchpoints into all of x86's debug registers and
# deletes them. Then replay must find async_signal_jit's SIGBUS with a
# hardware breakpoint on the JIT instruction, which needs a free debug
# register. After the signal gdb inserts as many watchpoints again.
send_gdb('break main')
expect_gdb('Breakpoint 1')
send_gdb('c')
expect_gdb('Breakpoint 1, main')
if get_exe_arch() == 'aarch64':
    skipped('rr sets aarch64 watchpoints with ptrace, and the kernel keeps '
            'their debug registers reserved after they are deleted')
watchpoints = 4
for i in range(watchpoints):
    send_gdb('watch -l ((char*)&sa)[%d]' % (8 * i))
    expect_gdb('atchpoint %d' % (i + 2))
    expect_gdb(r'\(rr\) ')
send_gdb('stepi')
if expect_list([re.compile('Could not insert'), re.compile(r'\(rr\) ')]) == 0:
    failed('could not insert the watchpoints')
send_gdb('delete %s' % ' '.join(str(i + 2) for i in range(watchpoints)))
send_gdb('c')
expect_gdb('received signal SIGBUS')
# Replay is done with its breakpoint, so all debug registers are free for
# watchpoints again.
for i in range(watchpoints):
    send_gdb('watch -l ((char*)&after_sigbus)[%d]' % (8 * i))
    expect_gdb('atchpoint %d' % (watchpoints + i + 2))
    expect_gdb(r'\(rr\) ')
send_gdb('c')
if expect_list([re.compile('Could not insert'),
                re.compile('exited normally')]) == 0:
    failed('could not insert the watchpoints after the signal')
ok()
