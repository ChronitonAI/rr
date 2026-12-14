import re
from util import *

# With the watchpoint limit 'all', watchpoints can use every debug register,
# including the one rr needs to replay async_signal_jit's SIGBUSes in JIT code.
# rr then single-steps to them. rr replay --watchpoint-limit sets the limit;
# rr-watchpoint-limit changes it for the rest of the session, but not to auto
# while more watchpoints are set than auto allows. rr explains the refusals
# that auto causes, but not those that the CPU causes.
x86 = get_exe_arch() != 'aarch64'
(description, fallbacks) = watchpoint_limit('all', 'all')
# The limit was already all, so no watchpoint was refused for want of it.
if expect_list([re.compile('not retried by LLDB'), re.compile(r'\(rr\) ')]) == 0:
    failed('rr asked to set refused watchpoints again although the limit '
           'was already all')
if fallbacks != 0:
    failed('rr single-stepped to asynchronous events %d times before running'
           % fallbacks)
if x86 and not re.match(r'Watchpoints and hardware breakpoints in this process '
                        r'can use all 4 debug registers; when they do, rr '
                        r'single-steps to asynchronous events in writable or '
                        r'shared code in this process \(first at event \d+\)\.$',
                        description):
    failed('unexpected limit "%s"' % description)

send_gdb('rr-watchpoint-limit 3')
expect_gdb(r'Usage: rr-watchpoint-limit \[auto\|all\]')

(description, fallbacks) = watchpoint_limit('auto', 'auto')
if x86 and not description.startswith('Watchpoints and hardware breakpoints '
                                      'in this process can use 3 of the 4 '
                                      'debug registers;'):
    failed('unexpected limit "%s"' % description)

bp = breakpoint_at_function('before_jit')
cont()
expect_breakpoint_stop(bp)
restart_replay()
expect_breakpoint_stop(bp)
watchpoint_limit('', 'auto')

watchpoint_limit('all', 'all')
expect_gdb('Watchpoints refused earlier are not retried by LLDB; set them again.')
send_gdb('delete %d' % bp)
code_page = address_of('code_page')
if x86:
    # gdb then inserts watchpoints when they're set, and keeps them inserted
    # while stopped, as LLDB does.
    send_gdb('set breakpoint always-inserted on')
watchpoints = []
for i in range(4 if x86 else 1):
    watchpoints.append(watchpoint_at_address(code_page + 64 + 8 * i, 1))
    if expect_list([re.compile('Could not insert'),
                    re.compile(r'\(rr\) ')]) == 0:
        failed('could not insert the watchpoints')
if x86:
    # A fifth doesn't fit in the CPU's debug registers. gdb says so, and rr
    # adds nothing.
    fifth = watchpoint_at_address(code_page + 64 + 8 * 4, 1)
    if expect_list([re.compile('rr: hardware watchpoint refused'),
                    re.compile('Could not insert')]) == 0:
        failed('rr explained a refusal by the CPU')
    expect_gdb(r'\(rr\) ')
    send_gdb('delete %d' % fifth)
cont()
if expect_list([re.compile('Could not insert'),
                re.compile('received signal SIGBUS')]) == 0:
    failed('could not insert the watchpoints')
(description, fallbacks) = watchpoint_limit('', 'all')
if x86:
    if fallbacks == 0:
        failed('rr did not single-step to the SIGBUS')
    send_gdb('rr-watchpoint-limit auto')
    expect_gdb(r'The watchpoints and hardware breakpoints that are set \(4\) '
               r'need 4 debug registers, but auto lets them use 3\. Delete some '
               r'before setting the limit to auto\.')
    watchpoint_limit('', 'all')
    send_gdb('delete %d' % watchpoints.pop())
    watchpoint_limit('auto', 'auto')
    # rr refuses a fourth now, and says why.
    refused = watchpoint_at_address(code_page + 64 + 8 * 3, 1)
    if expect_list([re.compile('rr: hardware watchpoint refused: in this '
                               'process'),
                    re.compile('Could not insert')]) == 1:
        failed('rr did not explain why it refused the fourth watchpoint')
    expect_gdb('Could not insert')
    expect_gdb(r'\(rr\) ')
    send_gdb('delete %d' % refused)
    # The JIT task still has four debug registers reserved. rr replaces it
    # before replaying on, so it doesn't single-step to the second SIGBUS.
cont()
if expect_list([re.compile('Could not insert'),
                re.compile('received signal SIGBUS')]) == 0:
    failed('could not insert the watchpoints')
if x86 and watchpoint_limit('', 'auto')[1] != fallbacks:
    failed('rr single-stepped to the second SIGBUS')
cont()
expect_gdb('exited normally')
ok()
