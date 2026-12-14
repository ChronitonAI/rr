import os
import re
from util import *

# With the watchpoint limit auto, watchpoints and hardware breakpoints can use
# the debug registers that rr doesn't need for its own breakpoint, and rr
# explains why it refuses more. The recording's SIGBUSes in JIT code need one
# (WATCHPOINT_LIMIT_NEED=1), unless the JIT code isn't writable when it runs
# (WATCHPOINT_LIMIT_NEED=0). Either way rr replays them without single-stepping
# to them.
need = os.environ['WATCHPOINT_LIMIT_NEED'] == '1'
if get_exe_arch() == 'aarch64':
    skipped('rr keeps no debug register for itself on aarch64')

(description, fallbacks) = watchpoint_limit()
if need:
    budget = 3
    expected = (r'Watchpoints and hardware breakpoints in this process can use '
                r'3 of the 4 debug registers; rr needs the 4th to replay '
                r'asynchronous events in writable or shared code '
                r'\(first at event \d+\)\.$')
else:
    budget = 4
    expected = (r'Watchpoints and hardware breakpoints in this process can use '
                r'all 4 debug registers\.$')
if not re.match(expected, description):
    failed('unexpected limit "%s"' % description)

bp = breakpoint_at_function('before_jit')
cont()
expect_breakpoint_stop(bp)
send_gdb('delete %d' % bp)
code_page = address_of('code_page')
for i in range(budget):
    watchpoint_at_address(code_page + 64 + 8 * i, 1)
    expect_gdb(r'\(rr\) ')
if need:
    watchpoint_at_address_fail(
        code_page + 64 + 8 * budget, 1,
        r"rr: hardware watchpoint refused: in this process \([^\r\n]*"
        r"async_signal_jit[^\r\n]*, since event \d+\) watchpoints and hardware "
        r"breakpoints can use 3 of the 4 debug registers; rr needs the 4th to "
        r"replay asynchronous events in writable or shared code \(first at "
        r"event \d+\)\. 'rr-watchpoint-limit all' lets them use all 4, but rr "
        r"then single-steps to those events, which can be slow\.")
    expect_gdb(r'\(rr\) ')
for i in range(2):
    cont()
    if expect_list([re.compile('Could not insert'),
                    re.compile('received signal SIGBUS')]) == 0:
        failed('could not insert the watchpoints')
if watchpoint_limit() != (description, 0):
    failed('rr single-stepped to the SIGBUSes')
cont()
expect_gdb('exited normally')
ok()
