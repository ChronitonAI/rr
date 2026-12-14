import os
import re
from util import *

# rr-watchpoint-limit says how many debug registers watchpoints can use, and
# how often rr single-stepped to asynchronous-event targets because no debug
# register was free for its breakpoint.
need = os.environ['WATCHPOINT_LIMIT_NEED'] == '1'

arch = get_exe_arch()
(description, fallbacks) = watchpoint_limit()
if fallbacks != 0:
    failed('rr single-stepped to asynchronous events %d times before running'
           % fallbacks)
if arch == 'aarch64':
    m = re.match(r'Watchpoints in this process can use all (\d+) watchpoint '
                 r'registers; hardware breakpoints can use all (\d+) breakpoint '
                 r'registers(; once a watchpoint or hardware breakpoint has '
                 r'been set in this process, rr may single-step to '
                 r'asynchronous events in writable or shared code '
                 r'\(first at event \d+\))?\.$', description)
    if not m or int(m.group(1)) < 1 or int(m.group(2)) < 1:
        failed('unexpected limit "%s"' % description)
    if need != (m.group(3) is not None):
        failed('unexpected need for a debug register in "%s"' % description)
else:
    m = re.match(r'Watchpoints and hardware breakpoints in this process can '
                 r'use (all (\d+)|(\d+) of the (\d+)) debug registers', description)
    if not m:
        failed('unexpected limit "%s"' % description)
    if need:
        if (m.group(3), m.group(4)) != ('3', '4'):
            failed('expected 3 of the 4 debug registers in "%s"' % description)
        if not re.search(r'; rr needs the 4th to replay asynchronous events in '
                         r'writable or shared code \(first at event \d+\)\.$',
                         description):
            failed('expected the recorded need in "%s"' % description)
    elif m.group(2) != '4' or not description.endswith('debug registers.'):
        failed('expected all 4 debug registers in "%s"' % description)

if need:
    for i in range(2):
        cont()
        expect_signal_stop('SIGBUS')
    if watchpoint_limit() != (description, 0):
        failed('the query changed after the SIGBUSes')
cont()
expect_gdb('exited normally')
ok()
