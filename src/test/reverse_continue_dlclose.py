from util import *

send_lldb('version')
expect_debugger(r'lldb version (\d+)\.')
if int(last_match().group(1)) < 21:
    skipped('LLDB before 21 has no "process continue -R"')

# How LLDB prints |lib_func| while it doesn't know libm, and while it does
# ("(libm.so.6`__cos_fma ...)", or an unnamed symbol if libm is stripped).
unknown = r'\(double \(\*\)\(double\)\) (\$\d+ = )?0x[0-9a-f]+\r?\n'
known = r'\(double \(\*\)\(double\)\) (\$\d+ = )?0x[0-9a-f]+ \(libm\.so\.6`'

unloaded = breakpoint_at_function('library_unloaded')
cont()
expect_breakpoint_stop(unloaded)
send_lldb('print lib_func')
expect_debugger(unknown)

# Running backward over dlclose must make LLDB know libm again.
loaded = breakpoint_at_function('library_loaded')
send_lldb('process continue -R')
expect_breakpoint_stop(loaded)
send_lldb('print lib_func')
expect_debugger(known)

# And running forward over it again must make it forget libm.
send_lldb('process continue -F')
expect_breakpoint_stop(unloaded)
send_lldb('print lib_func')
expect_debugger(unknown)

ok()
