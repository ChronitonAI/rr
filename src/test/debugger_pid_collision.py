from util import *
import re

# The debugger must use the recorded executable, not the executable of the
# local process that has the recorded pid.
send_debugger('break C', 'breakpoint set --name C')
if expect_list([re.compile(r'Breakpoint 1 at 0x|Breakpoint 1: where ='),
                re.compile(r'not defined|no locations')]) != 0:
    failed('C not found in the executable')
cont()
expect_rr('calling C')
expect_breakpoint_stop(1)

ok()
