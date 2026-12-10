import re
from util import *

# Two threads in turn make a system call and then run JIT code that gets a
# SIGBUS, which replay finds with a hardware breakpoint on the JIT
# instruction. gdb steps each thread over the system call with hardware
# watchpoints in all of x86's debug registers, then deletes them. rr
# removes deleted watchpoints from one thread of the address space right
# away and from the others when they next run, so in one of the two threads
# they must be removed before replay sets the breakpoint. After the first
# thread's signal, that thread writes four watched bytes, and gdb watches
# all four: replay must have freed its breakpoint's debug register.
send_gdb('break *yield_insn')
expect_gdb('Breakpoint 1')
send_gdb('c')
expect_gdb('Breakpoint 1, ')
if get_exe_arch() == 'aarch64':
    skipped('rr sets aarch64 watchpoints with ptrace, and the kernel keeps '
            'their debug registers reserved after they are deleted')
watchpoints = 4
next_watchpoint = 2

def watch_all():
    global next_watchpoint
    numbers = []
    for i in range(watchpoints):
        send_gdb('watch -l watched[%d]' % (8 * i))
        expect_gdb('atchpoint %d' % next_watchpoint)
        expect_gdb(r'\(rr\) ')
        numbers.append(next_watchpoint)
        next_watchpoint += 1
    return numbers

def delete(numbers):
    send_gdb('delete %s' % ' '.join(str(n) for n in numbers))
    expect_gdb(r'\(rr\) ')

for thread in range(2):
    if thread > 0:
        send_gdb('c')
        expect_gdb('Breakpoint 1, ')
    numbers = watch_all()
    send_gdb('stepi')
    if expect_list([re.compile('Could not insert'),
                    re.compile(r'\(rr\) ')]) == 0:
        failed('could not insert the watchpoints')
    delete(numbers)
    send_gdb('c')
    expect_gdb('received signal SIGBUS')
    if thread == 0:
        numbers = watch_all()
        for n in numbers:
            send_gdb('c')
            if expect_list([re.compile('Could not insert'),
                            re.compile(r'atchpoint %d: ' % n)]) == 0:
                failed('could not insert the watchpoints after the signal')
            expect_gdb('New value = 1')
            expect_gdb(r'\(rr\) ')
        delete(numbers)
send_gdb('c')
expect_gdb('exited normally')
ok()
