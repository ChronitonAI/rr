import re
from util import *

# Starting a call of a function of the program inserts the hardware
# breakpoints in the diversion. One that doesn't fit the limit is refused
# there, the call doesn't start, and debugging goes on.
if get_exe_arch() == 'aarch64':
    skipped('rr keeps no debug register for itself on aarch64')
# gdb 14.1 to 17.0 stop reading commands after a breakpoint insertion error
# while starting a call (PR gdb/33068).
gdb_version = get_gdb_version()
if 14.1 <= gdb_version < 17.1:
    skipped('gdb %s stops reading commands after the refusal' % gdb_version)

bp = breakpoint_at_function('before_jit')
cont()
expect_breakpoint_stop(bp)
code_page = address_of('code_page')
expect_gdb(r'\(rr\) ')
# Hardware breakpoints in the JIT page, where only its first bytes run.
hbreaks = []
for i in range(4):
    send_gdb('hbreak *0x%x' % (code_page + 16 * (i + 1)))
    expect_gdb(r'Hardware assisted breakpoint (\d+)')
    hbreaks.append(int(last_match().group(1)))
    expect_gdb(r'\(rr\) ')
send_gdb('call before_jit()')
expect_rr('rr: hardware breakpoint refused: in this process')
expect_gdb('Cannot insert hardware breakpoint %d' % hbreaks[3])
expect_gdb('An error occurred while in a function called from GDB')
expect_gdb(r'\(rr\) ')
send_gdb('print 12345+1')
expect_gdb('= 12346')
expect_gdb(r'\(rr\) ')

# Without the refused breakpoint the call runs to the breakpoint at
# before_jit, and then to its end.
send_gdb('delete %d' % hbreaks[3])
expect_gdb(r'\(rr\) ')
cont()
expect_breakpoint_stop(bp)
expect_gdb(r'\(rr\) ')
send_gdb('bt')
expect_gdb('<function called from gdb>')
expect_gdb(r'\(rr\) ')
cont()
expect_gdb('Continuing.')
expect_gdb(r'\(rr\) ')

send_gdb('delete %s' % ' '.join(str(n) for n in [bp] + hbreaks[:3]))
expect_gdb(r'\(rr\) ')
for i in range(2):
    cont()
    expect_signal_stop('SIGBUS')
cont()
expect_gdb('exited normally')
ok()
