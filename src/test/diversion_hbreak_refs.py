import re
from util import *

# With always-inserted on, gdb sets a hardware breakpoint again to change its
# condition, and removes it once when it is deleted. In a function called
# from gdb, the deleted breakpoints must then not take debug registers.
def expect_no_error():
    if expect_list([re.compile(r'Could not insert hardware|'
                               r'Cannot insert hardware breakpoint|'
                               r'Remote failure reply|'
                               r'Remote communication error|'
                               r'Remote connection closed'),
                    re.compile(r'\(rr\) ')]) == 0:
        failed('unexpected error')

# Hardware breakpoints in functions that don't run.
def hbreak(function):
    send_gdb('hbreak *%s' % function)
    expect_gdb(r'Hardware assisted breakpoint (\d+)')
    number = int(last_match().group(1))
    expect_no_error()
    return number

bp = breakpoint_at_function('breakpoint')
cont()
expect_breakpoint_stop(bp)
expect_gdb(r'\(rr\) ')
call_bp = breakpoint_at_function('mutate_var')
expect_gdb(r'\(rr\) ')

send_gdb('set breakpoint always-inserted on')
expect_gdb(r'\(rr\) ')
hbreaks = [hbreak('print_nums'), hbreak('alloc_and_print')]
send_gdb('call mutate_var()')
expect_gdb('The program being debugged stopped while in a function called from GDB')
expect_gdb(r'\(rr\) ')
for n in hbreaks:
    send_gdb('condition %d 1' % n)
    expect_no_error()
send_gdb('delete %s' % ' '.join(str(n) for n in hbreaks))
expect_no_error()
# Together with the deleted ones, these would need more debug registers than
# x86 has.
new_hbreaks = [hbreak(function)
               for function in ['make_unhandled_syscall', 'print_time',
                                'xmm_arg']]
cont()
expect_rr('var is 22')
expect_no_error()

send_gdb('delete %s' % ' '.join(str(n) for n in [bp, call_bp] + new_hbreaks))
expect_gdb(r'\(rr\) ')
cont()
expect_rr('EXIT-SUCCESS')
expect_gdb('exited normally')
ok()
