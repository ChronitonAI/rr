from util import *

mapped = breakpoint_at_function('mapped')
remapped = breakpoint_at_function('remapped')
unmapped = breakpoint_at_function('unmapped')
end = breakpoint_at_function('breakpoint')

def breakpoint_in_page():
    send_debugger('break *(page + 64)', 'breakpoint set -a "page + 64"')
    expect_debugger(r'Breakpoint (\d+)')
    return int(last_match().group(1))

def delete_breakpoint(number):
    send_debugger(f'delete {number}', f'breakpoint delete {number}')

cont()
expect_breakpoint_stop(mapped)
page_bp = breakpoint_in_page()

# The program replaces the page with a new one at the same address. Removing
# the breakpoint must not write the old page's bytes into the new page, and
# reading the new page must not show them.
cont()
expect_breakpoint_stop(remapped)
expect_expression('*(int*)(page + 64)', 0x55667788)

# The program unmaps the page. Removing the breakpoint must not write to the
# unmapped memory.
cont()
expect_breakpoint_stop(unmapped)
delete_breakpoint(page_bp)

cont()
expect_breakpoint_stop(end)
expect_expression('*(int*)(page + 64)', 0x0a0b0c0d)

if debugger_type == 'GDB':
    # reverse-continue replays from an earlier checkpoint with the breakpoints
    # applied. This one goes into the first two pages mapped at its address,
    # and replay takes it out again at the stops in remapped() and unmapped(),
    # after those pages were replaced or unmapped.
    page_bp = breakpoint_in_page()
    send_gdb('reverse-continue')
    expect_breakpoint_stop(unmapped)
    delete_breakpoint(page_bp)
    cont()
    expect_breakpoint_stop(end)
    expect_expression('*(int*)(page + 64)', 0x0a0b0c0d)

ok()
