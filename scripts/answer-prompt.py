#!/usr/bin/env python3
# Run a command on a pseudo-terminal and type $PASS at each passphrase prompt. For interop.sh only: age reads
# passphrases from the terminal and nowhere else. The passphrase there is a throwaway made for the check.
import os, pty, re, select, sys, time

pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[1], sys.argv[1:])
seen, answered, deadline = b'', 0, time.time() + 120
while time.time() < deadline:
    if select.select([fd], [], [], 0.2)[0]:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        seen += chunk
    prompts = len(re.findall(rb'(?i)(enter|confirm) passphrase[^\n]*: ', seen))
    if prompts > answered:
        time.sleep(0.2)
        os.write(fd, os.environ['PASS'].encode() + b'\r')
        answered += 1
else:
    os.kill(pid, 9)
status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
if status:
    sys.stderr.write(seen.decode(errors='replace'))
sys.exit(1 if status else 0)
