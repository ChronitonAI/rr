from util import *
import re

# Single-step backward over patched_syscall()'s patched code (see
# stepi_patched_syscall.c): from its end back to the syscall instruction,
# as if the patched instructions were one instruction, and forward again.

def read_address(name):
    send_gdb(f'p/x (unsigned long){name}')
    expect_gdb(r'= (0x[0-9a-f]+)')
    value = int(last_match().group(1), 16)
    expect_gdb(r'\(rr\)')
    return value

def step(command, expected, what):
    send_gdb(command)
    expect_gdb(r'\(rr\)')
    pc = read_address('$pc')
    if pc != expected:
        failed(f'{command} {what} went to {pc:#x}, not {expected:#x}')

breakpoint = breakpoint_at_function('breakpoint')
cont()
expect_breakpoint_stop(breakpoint)
cont()
expect_breakpoint_stop(breakpoint)
expect_gdb(r'\(rr\)')

# The first call patched the syscall instruction.
start = read_address('patched_syscall')
syscall_insn = read_address('syscall_insn')
patch_end = read_address('patch_end')

send_gdb(f'break *{patch_end:#x}')
expect_gdb(r'Breakpoint (\d+)')
end_bp = int(last_match().group(1))
cont()
expect_breakpoint_stop(end_bp)
expect_gdb(r'\(rr\)')

step('reverse-stepi', syscall_insn, 'from the end of the patched code')
backtrace()
for function in ['patched_syscall', 'main']:
    if expect_list([re.compile(r'\?\?'),
                    re.compile(r' %s\b' % function)]) == 0:
        failed('backtrace has an unknown frame')
expect_gdb(r'\(rr\)')
step('reverse-stepi', start, 'from the syscall instruction')
step('stepi', syscall_insn, 'to the syscall instruction')
step('stepi', patch_end, 'from the syscall instruction')

ok()
