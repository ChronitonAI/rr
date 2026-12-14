import re
from util import *

# Calling a function of the program runs it in a diversion. There, hardware
# breakpoints and watchpoints get the same limit as in replay, a refused one
# doesn't make rr fail, and rr-watchpoint-limit doesn't end the call. gdb
# doesn't insert watchpoints in calls, so this uses hardware breakpoints.
if get_exe_arch() == 'aarch64':
    skipped('rr keeps no debug register for itself on aarch64')

def expect_no_error():
    if expect_list([re.compile(r'Could not insert hardware|'
                               r'Cannot insert hardware breakpoint|'
                               r'received signal SIGTRAP|'
                               r'Remote failure reply|'
                               r'Remote communication error|'
                               r'Remote connection closed'),
                    re.compile(r'\(rr\) ')]) == 0:
        failed('unexpected error')

def hbreak(address):
    send_gdb('hbreak *0x%x' % address)
    expect_gdb(r'Hardware assisted breakpoint (\d+)')
    number = int(last_match().group(1))
    expect_no_error()
    return number

bp = breakpoint_at_function('before_jit')
cont()
expect_breakpoint_stop(bp)
code_page = address_of('code_page')
expect_gdb(r'\(rr\) ')

# Hardware breakpoints in the JIT page, where only its first bytes run.
# With always-inserted, gdb keeps them inserted while stopped, and changes
# their conditions by setting them again.
send_gdb('set breakpoint always-inserted on')
hbreaks = [hbreak(code_page + 80), hbreak(code_page + 96)]
# The call stops at the breakpoint at before_jit.
send_gdb('call before_jit()')
expect_gdb('The program being debugged stopped while in a function called from GDB')
expect_gdb(r'\(rr\) ')
# Set them again in the call, then remove them once. Then they must not
# take debug registers in the call any more.
for n in hbreaks:
    send_gdb('condition %d 1' % n)
    expect_no_error()
send_gdb('delete %s' % ' '.join(str(n) for n in hbreaks))
expect_no_error()
send_gdb('set breakpoint always-inserted off')
expect_gdb(r'\(rr\) ')

for i in range(3):
    hbreak(code_page + 16 * (i + 1))
refused = hbreak(code_page + 64)
cont()
expect_rr('rr: hardware breakpoint refused: in this process')
expect_gdb('Cannot insert hardware breakpoint %d' % refused)
expect_gdb(r'\(rr\) ')
description = watchpoint_limit()[0]
if not description.startswith('Watchpoints and hardware breakpoints in this '
                              'process can use 3 of the 4 debug registers;'):
    failed('unexpected limit "%s"' % description)
send_gdb('bt')
expect_gdb('<function called from gdb>')
expect_gdb(r'\(rr\) ')
send_gdb('delete %d' % refused)
expect_gdb(r'\(rr\) ')
cont()
expect_no_error()

send_gdb('delete %d' % bp)
expect_gdb(r'\(rr\) ')
for i in range(2):
    cont()
    if expect_list([re.compile('Cannot insert'),
                    re.compile('received signal SIGBUS')]) == 0:
        failed('could not insert the hardware breakpoints')
if watchpoint_limit()[1] != 0:
    failed('rr single-stepped to the SIGBUSes')
cont()
expect_gdb('exited normally')
ok()
