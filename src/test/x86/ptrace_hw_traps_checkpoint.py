from util import *

# The ptracer in ptrace_hw_traps_gdb has set the addresses of its tracee's
# execute breakpoint and write watchpoint but hasn't enabled them in DR7 yet.
# The tracee's traps must replay after restarting from a checkpoint taken
# there.
send_gdb('break addresses_poked')
expect_gdb('Breakpoint 1')
send_gdb('c')
expect_gdb('Breakpoint 1, addresses_poked')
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
