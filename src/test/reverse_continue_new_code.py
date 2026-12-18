from util import *

end = breakpoint_at_function('breakpoint')
cont()
expect_breakpoint_stop(end)

send_gdb('break *code')
expect_gdb(r'Breakpoint (\d+)')
code_bp = int(last_match().group(1))
breakpoint_at_function('data_mapped')

# reverse-continue replays with these breakpoints from before the program
# mapped first a data page, then the code at |code|. The breakpoint at |code|
# must stay out of the data, which the program checks after data_mapped(),
# and go into the code.
send_gdb('reverse-continue')
expect_breakpoint_stop(code_bp)
expect_expression('$pc == code', 1)

ok()
