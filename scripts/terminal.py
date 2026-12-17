#!/usr/bin/env python3
# The built command line, used the way a person does: on a real (pseudo) terminal, with a throwaway key and made-up
# values. Checks that nothing typed is shown, and that a pasted multi-line value reaches the task whole.
import json, os, pty, re, select, subprocess, sys, tempfile, time

bin = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'bin', 'cairn.mjs')
home, project = tempfile.mkdtemp(prefix='ct'), tempfile.mkdtemp(prefix='ct')
env = {**os.environ, 'CAIRN_HOME': home}
PASS = 'a throwaway passphrase'
PEM = '-----BEGIN PRIVATE KEY-----\n' + '\n'.join(c * 64 for c in 'MNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz') + '\n-----END PRIVATE KEY-----\n'

def cairn(args, answers=()):
    """Run it on a terminal. `answers` are (prompt pattern, what to type)."""
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(project)
        os.execvpe('node', ['node', bin, *args], env)
    seen, waiting, end = b'', list(answers), time.time() + 60
    while time.time() < end:
        if not select.select([fd], [], [], 0.2)[0]:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        seen += chunk
        if waiting and re.search(waiting[0][0], seen.decode(errors='replace')):
            time.sleep(0.2)
            data = waiting.pop(0)[1].encode()
            while data:  # a terminal takes a paste in pieces
                data = data[os.write(fd, data[:512]):]
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    text = seen.decode(errors='replace')
    assert PASS not in text and 'M' * 20 not in text and 'q' * 20 not in text, 'something typed or secret was shown'
    if code:
        sys.exit(f'cairn {" ".join(args)} exited {code}:\n{text}')
    return text

with open(os.path.join(project, 'cairn.json'), 'w') as f:
    json.dump({'version': 1, 'tasks': {'show': {'argv': ['node', 'show.js'], 'env': ['PEM']}}}, f)
with open(os.path.join(project, 'show.js'), 'w') as f:
    f.write("const v = process.env.PEM; console.log('sum=' + require('node:crypto').createHash('sha256').update(v).digest('hex')); for (const l of v.split('\\n')) console.log('> ' + l);")

import hashlib
want = 'sum=' + hashlib.sha256(PEM.encode()).hexdigest()
cairn(['init', 'alice'], [('New passphrase: ', PASS + '\r'), ('again: ', PASS + '\r')])
cairn(['set', 'PEM', '--multiline'], [('Passphrase: ', PASS + '\r'), (r'Ctrl-D\): ', PEM.replace('\n', '\r') + '\x04')])
cairn(['allow'], [(r'cancel\): ', PASS + '\r')])
assert want in cairn(['run', 'show'], [(r'each time\): ', PASS + '\r')]), 'the task got a different value'
if '--unlock' in sys.argv:  # needs a sandbox
    cairn(['unlock'], [('Passphrase: ', PASS + '\r')])
    r = subprocess.run(['node', bin, 'run', 'show'], cwd=project, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    cairn(['lock'])
    assert want in r.stdout and r.returncode == 0, r.stdout + r.stderr
    assert 'M' * 20 not in r.stdout
print('terminal ok')
