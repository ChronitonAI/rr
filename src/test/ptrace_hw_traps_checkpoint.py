from util import *

# The ptracer in ptrace_hw_traps_gdb arms its tracee's execute breakpoint
# and a write watchpoint, which it then moves. The tracee's traps must
# replay after restarting from a checkpoint taken in between.
send_gdb('break slots_armed')
expect_gdb('Breakpoint 1')
send_gdb('c')
expect_gdb('Breakpoint 1, slots_armed')
send_gdb('checkpoint')
expect_gdb('Checkpoint 1 at')
send_gdb('delete 1')
send_gdb('c')
expect_gdb('exited normally')
send_gdb('restart 1')
expect_gdb('stopped')
send_gdb('c')
expect_gdb('exited normally')
ok()
