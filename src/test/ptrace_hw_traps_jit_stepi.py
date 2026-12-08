import re
from util import *

# The ptracer in ptrace_hw_traps_jit fills its tracee's execute breakpoint
# slots, and the tracee hits one. gdb singlesteps the tracee into its JIT
# code to the SIGBUS, which replay finds with a breakpoint in a debug
# register that ptrace holds. After the signal the tracee runs the JIT code
# again.
send_gdb('break before_jit')
expect_gdb('Breakpoint 1')
send_gdb('c')
expect_gdb('received signal SIGTRAP')
send_gdb('c')
expect_gdb('Breakpoint 1, before_jit')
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
