from util import *
import re

send_gdb('b constructor')
expect_gdb('Make breakpoint pending on future shared library load?')

send_gdb('y')
expect_gdb('Breakpoint 1')

send_gdb('c')
# If rr can't serve libtest_lib, the breakpoint stays pending and replay
# runs to the end.
index = expect_list([re.compile(r'Breakpoint 1, constructor'),
                     re.compile(r'SIGKILL|' + history_end_regex())])
if index != 0:
    failed('libtest_lib was not loaded')

ok()
