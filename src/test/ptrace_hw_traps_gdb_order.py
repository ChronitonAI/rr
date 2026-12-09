import re
from util import *

# ptrace_hw_traps_gdb's tracee with a gdb hardware breakpoint and watchpoint
# on the ptracer's: gdb must see the same stops in the same order as when
# replay finds each trap like an asynchronous signal. Per iteration: gdb's
# breakpoint, the ptracer's execute trap (which gdb reports as its
# breakpoint again), the read of ptracer_watched, then the write, which x86
# reports after the ptracer's trap and aarch64 before it.

ITERATIONS = 3

send_gdb('break traps_armed')
expect_gdb('Breakpoint 1')
send_gdb('c')
expect_gdb('Breakpoint 1, traps_armed')
send_gdb('hbreak *exec_target')
expect_gdb('Hardware assisted breakpoint 2')
send_gdb('awatch -l ptracer_watched')
expect_gdb(r'Hardware access \(read/write\) watchpoint 3')
expected = []
for i in range(ITERATIONS):
    write = 'value %d' % i if i == 0 else 'New value = %d' % i
    read = 'value %d' % max(i - 1, 0)
    if get_exe_arch() == 'aarch64':
        expected += ['breakpoint', 'breakpoint', read, 'trap', write]
    else:
        expected += ['breakpoint', 'breakpoint', read, write, 'trap']
expected.append('exit')
stops = []
while len(stops) < len(expected):
    send_gdb('c')
    k = expect_list([re.compile('received signal SIGTRAP'),
                     re.compile('Breakpoint 2, '),
                     re.compile(r'watchpoint 3: -location ptracer_watched\s+'
                                r'(Value = \d+|Old value = \d+\s+New value = \d+)'),
                     re.compile('exited normally')])
    if k == 2:
        m = re.search(r'New value = (\d+)|Value = (\d+)', last_match().group(0))
        stops.append('New value = %s' % m.group(1) if m.group(1)
                     else 'value %s' % m.group(2))
    else:
        stops.append(['trap', 'breakpoint', None, 'exit'][k])
    if k == 3:
        break
if stops != expected:
    failed('stops %s, expected %s' % (stops, expected))
ok()
