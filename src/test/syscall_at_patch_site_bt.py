from util import *

def expect_blocked_threads():
    # The reader thread is blocked in read(), the waiter thread in wait4().
    # rr performs those syscalls at the syscall instruction in libc, not in
    # an extended jump patch, so the debugger can unwind them.
    select_thread(2)
    backtrace()
    expect_debugger('[ `]reader')
    expect_debugger(r'\(rr\)')
    select_thread(3)
    backtrace()
    expect_debugger('[ `]waiter')
    expect_debugger(r'\(rr\)')

breakpoint = breakpoint_at_function('breakpoint')
cont()
expect_breakpoint_stop(breakpoint)
expect_blocked_threads()

if debugger_type == 'GDB':
    # The same after reverse execution.
    breakpoint0 = breakpoint_at_function('breakpoint0')
    send_gdb('reverse-continue')
    expect_breakpoint_stop(breakpoint0)
    expect_blocked_threads()
    cont()
    expect_breakpoint_stop(breakpoint)
    expect_blocked_threads()

if debugger_type == 'GDB':
    # Leave the blocked wait4. It completes when the main thread lets the
    # child exit. (Not the read: glibc's __libc_read is inlined into itself,
    # and gdb finishes an inlined frame by stepping, which stops in the
    # extended jump patch's copy of the instructions after the syscall
    # instruction, where rr moves the task at the syscall's exit. LLDB's
    # step-out does the same; out of wait4, it stops with SIGTSTP here, also
    # without the syscallbuf.)
    select_thread(3)
    send_gdb('finish')
    expect_gdb('Run till exit')
    expect_gdb(r'\(rr\)')
    backtrace()
    expect_gdb('[ `]waiter')

ok()
