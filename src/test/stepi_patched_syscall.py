from util import *
import re

# patched_syscall()'s syscall instruction (see stepi_patched_syscall.c) jumps
# to an extended jump patch, which calls the syscall hook. The debugger
# should see the code as it was before it was patched, and single-step over
# the patched instructions as if they were one instruction.

def read_address(name):
    send_debugger(f'p/x (unsigned long){name}',
                  f'expression -f x -- (unsigned long){name}')
    expect_debugger(r'= (0x[0-9a-f]+)')
    value = int(last_match().group(1), 16)
    expect_debugger(r'\(rr\)')
    return value

def read_pc():
    send_debugger('p/x $pc', 'register read pc')
    expect_debugger(r'= (0x[0-9a-f]+)')
    value = int(last_match().group(1), 16)
    expect_debugger(r'\(rr\)')
    return value

def expect_backtrace_to_main():
    backtrace()
    for function in ['patched_syscall', 'main']:
        if expect_list([re.compile(r'\?\?'),
                        re.compile(r'[ `]%s\b' % function)]) == 0:
            failed('backtrace has an unknown frame')
    expect_debugger(r'\(rr\)')

breakpoint = breakpoint_at_function('breakpoint')
cont()
expect_breakpoint_stop(breakpoint)
cont()
expect_breakpoint_stop(breakpoint)
expect_debugger(r'\(rr\)')

# The first call patched the syscall instruction.
syscall_insn = read_address('syscall_insn')
patch_end = read_address('patch_end')

stub_scratch = read_address('stub_scratch')
watchpoint_stops_in_patch = read_address('watchpoint_stops_in_patch')

send_debugger(f'break *{syscall_insn:#x}', f'breakpoint set -a {syscall_insn:#x}')
expect_debugger(r'Breakpoint (\d+)')
bp = int(last_match().group(1))
cont()
expect_breakpoint_stop(bp)
expect_debugger(r'\(rr\)')
send_debugger(f'delete {bp}', f'breakpoint delete {bp}')
expect_debugger(r'\(rr\)')

stepi()
if debugger_type == 'LLDB':
    expect_debugger('stop reason = instruction step')
expect_debugger(r'\(rr\)')
pc = read_pc()
if pc != patch_end:
    failed(f'stepi from the syscall instruction went to {pc:#x}, not {patch_end:#x}')
expect_backtrace_to_main()

send_debugger('finish', 'thread step-out')
if debugger_type == 'GDB':
    expect_debugger('Run till exit')
else:
    expect_debugger('stop reason = step out')
expect_debugger(r'\(rr\)')
backtrace()
if expect_list([re.compile(r'#0 [^\n]*\bmain\b|frame #0: [^\n]*`main'),
                re.compile(r'\(rr\)')]) == 1:
    failed('finish didn\'t return to main')
expect_debugger(r'\(rr\)')

# Stop in the extended jump patch's stub, in the third call. The debugger
# can't unwind there, but a single-step goes to the end of the patched code.
# (On aarch64 the debugger's own single-step of the watched store already
# goes there; see stepi_patched_syscall.c.)
cont()
expect_breakpoint_stop(breakpoint)
expect_debugger(r'\(rr\)')
wp = watchpoint_at_address(stub_scratch, 4)
cont()
expect_watchpoint_stop(wp)
expect_debugger(r'\(rr\)')
delete_watchpoint(wp)
expect_debugger(r'\(rr\)')
if watchpoint_stops_in_patch:
    stepi()
    if debugger_type == 'LLDB':
        expect_debugger('stop reason = instruction step')
    expect_debugger(r'\(rr\)')
pc = read_pc()
if pc != patch_end:
    failed(f'stopped at {pc:#x} after the stub, not at {patch_end:#x}')
expect_backtrace_to_main()

# The patched code reads as the syscall instruction.
send_debugger(f'x/i {syscall_insn:#x}', f'memory read -s1 -fx -c2 {syscall_insn:#x}')
if expect_list([re.compile(r':\s+(syscall|int\s+\$0x80|svc)\b|: 0x0f 0x05|: 0xcd 0x80|: 0x01 0x00'),
                re.compile(r'\(rr\)')]) == 1:
    failed('the patched syscall instruction reads as patched code')
expect_debugger(r'\(rr\)')

ok()
