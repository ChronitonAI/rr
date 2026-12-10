import re
from util import *

# gdb inserts hardware watchpoints into all of x86's debug registers and
# deletes them. gdb singlesteps into async_signal_jit's JIT code to the
# SIGBUS; replay finds it with a hardware breakpoint, which needs a free
# debug register. After the signal the JIT code runs again.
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
send_gdb('break before_jit')
expect_gdb('Breakpoint %d' % (watchpoints + 2))
send_gdb('c')
expect_gdb('Breakpoint %d, before_jit' % (watchpoints + 2))
send_gdb('finish')
expect_gdb('Run till exit')
expect_gdb(r'\(rr\) ')
for i in range(30):
    send_gdb('stepi')
    if expect_list([re.compile('received signal SIGBUS'),
                    re.compile(r'\(rr\) ')]) == 0:
        break
else:
    failed('missing the SIGBUS')
# gdb can report the SIGBUS once more before the tracee runs on
send_gdb('c')
if expect_list([re.compile('received signal SIGBUS'),
                re.compile('exited normally')]) == 0:
    send_gdb('c')
    expect_gdb('exited normally')
ok()
