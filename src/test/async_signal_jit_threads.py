import re
from util import *

# The main thread and then a second thread each write a byte of |watched|
# after before_jit() and then take a SIGBUS in JIT code. Replay finds the
# SIGBUS with a hardware breakpoint on the JIT instruction, or by
# single-stepping when no debug register is free. At before_jit() gdb sets
# hardware watchpoints in all of x86's debug registers. rr programs them into
# one thread of the address space right away and into the others when they
# next run, which in one of the two threads is right when replay sets its
# breakpoint. gdb must stop at each thread's write.
if get_exe_arch() == 'aarch64':
    skipped('this test fills the x86 debug registers')
for thread in range(2):
    bp = breakpoint_at_function('before_jit')
    cont()
    expect_breakpoint_stop(bp)
    send_gdb('delete %d' % bp)
    watchpoints = []
    for i in range(4):
        watchpoints.append(watchpoint_at_address('&watched[%d]' % (8 * i), 1))
        expect_gdb(r'\(rr\) ')
    cont()
    if expect_list([re.compile('received signal SIGBUS'),
                    re.compile('atchpoint %d: ' % watchpoints[thread])]) == 0:
        failed('gdb did not stop at the write to watched[%d]' % (8 * thread))
    expect_gdb('New value = 1')
    send_gdb('delete %s' % ' '.join(str(n) for n in watchpoints))
    cont()
    expect_signal_stop('SIGBUS')
cont()
expect_gdb('exited normally')
ok()
