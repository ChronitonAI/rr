import re
from util import *

# gdb inserts hardware watchpoints into all of x86's debug registers, or one
# on aarch64, where rr then writes every breakpoint and watchpoint slot, and
# deletes them. The kernel keeps the registers reserved for ptrace. gdb
# singlesteps into async_signal_jit's JIT code to the SIGBUS, which replay
# finds with a breakpoint in a debug register. After the signal the JIT code
# runs again.
send_gdb('break main')
expect_gdb('Breakpoint 1')
send_gdb('c')
expect_gdb('Breakpoint 1, main')
watchpoints = 1 if get_exe_arch() == 'aarch64' else 4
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
