import os
import re
from util import *

# Hardware breakpoints and watchpoints share x86's debug registers, and a
# watchpoint needs one for each aligned part. rr keeps one for its own
# breakpoint at async_signal_jit's SIGBUSes (WATCHPOINT_LIMIT_NEED=1), and
# none in async_signal_jit_wx (WATCHPOINT_LIMIT_NEED=0). gdb inserts
# breakpoints and watchpoints in address order, so the refused one is the one
# at the highest address. They're all in the JIT page, where only its first
# bytes are written and run.
need = os.environ['WATCHPOINT_LIMIT_NEED'] == '1'
arch = get_exe_arch()
if arch == 'aarch64':
    skipped('this test fills the x86 debug registers')

def new_breakpoint(command):
    send_gdb(command)
    expect_gdb(r'(atchpoint|reakpoint) (\d+)')
    number = int(last_match().group(2))
    expect_gdb(r'\(rr\) ')
    return number

# Make gdb insert its breakpoints and watchpoints.
def inserted():
    send_gdb('stepi')
    if expect_list([re.compile(r'not insert hardware|Cannot insert hardware'),
                    re.compile(r'\(rr\) ')]) == 0:
        failed('gdb could not insert the breakpoints and watchpoints')

def refused(rr_message, gdb_message):
    send_gdb('stepi')
    expect_rr(rr_message)
    expect_gdb(gdb_message)
    expect_gdb(r'\(rr\) ')

def delete(numbers):
    send_gdb('delete %s' % ' '.join(str(n) for n in numbers))
    expect_gdb(r'\(rr\) ')

budget_hint = (r"in this process \([^\r\n]*async_signal_jit[^\r\n]*, since "
               r"event \d+\) watchpoints and hardware breakpoints can use 3 of "
               r"the 4 debug registers; rr needs the 4th to replay asynchronous "
               r"events in writable or shared code \(first at event \d+\)\.")
all_hint = (r" 'rr-watchpoint-limit all' lets them use all 4, but rr then "
            r"single-steps to those events, which can be slow\.")

bp = breakpoint_at_function('before_jit')
cont()
expect_breakpoint_stop(bp)
delete([bp])
code_page = address_of('code_page')
data = code_page + 256

# Two watchpoints and a hardware breakpoint use three registers.
numbers = [new_breakpoint('watch -l *(char*)0x%x' % (code_page + 128)),
           new_breakpoint('watch -l *(char*)0x%x' % (code_page + 136)),
           new_breakpoint('hbreak *0x%x' % (code_page + 512))]
inserted()
numbers.append(new_breakpoint('hbreak *0x%x' % (code_page + 528)))
if need:
    refused(r'rr: hardware breakpoint refused: ' + budget_hint +
            r' Use a software breakpoint unless the code is written at run '
            r'time\.' + all_hint,
            r'Cannot insert hardware breakpoint %d' % numbers[-1])
else:
    inserted()
delete(numbers)

# An unaligned 8-byte watchpoint uses two registers.
numbers = [new_breakpoint('watch -l *(long long*)0x%x' % (data + 4))]
inserted()
numbers.append(new_breakpoint('watch -l *(long long*)0x%x' % (data + 20)))
if need:
    refused(r'rr: hardware watchpoint refused: ' + budget_hint + all_hint,
            r'not insert hardware watchpoint %d' % numbers[-1])
else:
    inserted()
delete(numbers)

# An unaligned 40-byte watchpoint needs six, or ten if rr is a 32-bit program,
# which watches at most 4 bytes with each.
numbers = [new_breakpoint('watch -l *(char(*)[40])0x%x' % (data + 4))]
refused(r'rr: hardware watchpoint refused: watching 40 bytes at 0x%x needs '
        r'(6|10) debug registers; the CPU has 4\. Watch smaller parts\.'
        % (data + 4),
        r'not insert hardware watchpoint %d' % numbers[-1])
delete(numbers)

if arch == 'i386:x86-64':
    # The kernel refuses breakpoints at kernel addresses.
    numbers = [new_breakpoint('hbreak *0xffffffffff600000')]
    refused(r'rr: the kernel refused the debug registers for this hardware '
            r'breakpoint \(it may be outside user memory, or another perf '
            r'user may hold the debug registers\)\.',
            r'Cannot insert hardware breakpoint %d' % numbers[-1])
    delete(numbers)
ok()
