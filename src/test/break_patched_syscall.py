from util import *
import re

# Breakpoints in patched_syscall()'s patched code (see
# stepi_patched_syscall.c). At the syscall instruction, where the patched
# code jumps to its extended jump patch, a breakpoint works and the code
# reads as unpatched. After the syscall instruction, a breakpoint
# instruction would break the jump, even for a breakpoint set before the
# code was patched; rr puts the breakpoint into the extended jump patch's
# copy of the instruction instead.

def read_address(name):
    send_debugger(f'p/x (unsigned long){name}',
                  f'expression -f x -- (unsigned long){name}')
    expect_debugger(r'= (0x[0-9a-f]+)')
    value = int(last_match().group(1), 16)
    expect_debugger(r'\(rr\)')
    return value

def break_at(address):
    send_debugger(f'break *{address:#x}', f'breakpoint set -a {address:#x}')
    expect_debugger(r'Breakpoint (\d+)')
    number = int(last_match().group(1))
    expect_debugger(r'\(rr\)')
    return number

breakpoint = breakpoint_at_function('breakpoint')
cont()
expect_breakpoint_stop(breakpoint)
expect_debugger(r'\(rr\)')

syscall_insn = read_address('syscall_insn')
next_insn = read_address('next_insn')
patch_end = read_address('patch_end')
# aarch64 patches only the svc instruction.
inside = next_insn < patch_end

if inside:
    # Before the patch: the instruction after the syscall instruction.
    inside_bp = break_at(next_insn)
# The first call patches the code.
cont()
if expect_list([re.compile(r'Breakpoint %d, |stop reason = breakpoint %d\.' %
                           (breakpoint, breakpoint)),
                re.compile(r'FATAL')]) == 1:
    failed('replay failed after the code was patched')
expect_debugger(r'\(rr\)')

syscall_bp = break_at(syscall_insn)
cont()
expect_breakpoint_stop(syscall_bp)
expect_debugger(r'\(rr\)')
send_debugger('x/i $pc', f'memory read -s1 -fx -c2 {syscall_insn:#x}')
if expect_list([re.compile(r':\s+(syscall|int\s+\$0x80|svc)\b|: 0x0f 0x05|: 0xcd 0x80|: 0x01 0x00'),
                re.compile(r'\(rr\)')]) == 1:
    failed('the patched syscall instruction reads as patched code')
expect_debugger(r'\(rr\)')
send_debugger(f'delete {breakpoint} {syscall_bp}',
              f'breakpoint delete {breakpoint} {syscall_bp}')
expect_debugger(r'\(rr\)')

if inside:
    if debugger_type == 'LLDB':
        # LLDB doesn't reinsert its breakpoints; set it again now that the
        # code is patched.
        send_lldb(f'breakpoint delete {inside_bp}')
        expect_debugger(r'\(rr\)')
        inside_bp = break_at(next_insn)
    # rr puts the breakpoint into the extended jump patch's copy of the
    # instruction, which runs when the syscallbuf bails out: in the last
    # call, sched_yield.
    cont()
    if expect_list([re.compile(r'Breakpoint %d, |stop reason = breakpoint %d\.' %
                               (inside_bp, inside_bp)),
                    re.compile(r'EXIT-SUCCESS')]) == 1:
        failed('the breakpoint after the syscall instruction didn\'t hit')
    expect_debugger(r'\(rr\)')
    send_debugger('p/x $pc', 'register read pc')
    expect_debugger(r'= (0x[0-9a-f]+)')
    if int(last_match().group(1), 16) != next_insn:
        failed('stopped at %s, not %#x' % (last_match().group(1), next_insn))
    expect_debugger(r'\(rr\)')

cont()
expect_debugger('EXIT-SUCCESS')

ok()
