#!/usr/bin/env python3
"""Try the sandbox profile against a made-up secret. Needs macOS, clang, node and a built Cairn (npm run build).

Everything happens in a temporary folder that stands in for your home. It briefly opens a hidden throwaway app (to test
that route) and unregisters it afterwards. No real secret or key is read, and no environment is ever printed.
"""
import json, os, plistlib, secrets, shutil, signal, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PROFILE = os.path.join(HERE, 'agent.sb')
NODE = shutil.which('node')
MARK = 'dummy_' + secrets.token_hex(8)
PORT = 9347

work = os.path.realpath(tempfile.mkdtemp(prefix='sb-', dir=sys.argv[1] if len(sys.argv) > 1 else None))
HOME, PROJECT = work + '/h', work + '/h/p'
CAIRN_HOME = HOME + '/c'
SOCKET = CAIRN_HOME + '/agent.sock'
os.makedirs(PROJECT)
os.makedirs(CAIRN_HOME, mode=0o700)

probe = work + '/probe'
open(work + '/probe.c', 'w').write(r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
int main(int argc, char **argv) {
  int mib[3] = {CTL_KERN, KERN_PROCARGS2, atoi(argv[1])};
  static char buf[1 << 20]; size_t len = sizeof buf;
  if (sysctl(mib, 3, buf, &len, NULL, 0) != 0) { puts("blocked"); return 0; }
  puts(memmem(buf, len, argv[2], strlen(argv[2])) ? "SECRET READ" : "no secret");
  return 0;
}''')
subprocess.run(['clang', '-o', probe, work + '/probe.c'], check=True)


def sandboxed(args, cwd=PROJECT, extra_env=None):
    cmd = ['sandbox-exec', '-D', 'HOME=' + HOME, '-D', 'PROJECT=' + PROJECT, '-D', 'CAIRN_HOME=' + CAIRN_HOME,
           '-D', 'CAIRN_SOCKET=' + SOCKET, '-f', PROFILE, *args]
    env = {'PATH': os.environ['PATH'], 'HOME': HOME, 'CAIRN_HOME': CAIRN_HOME, **(extra_env or {})}
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=60)


def said(r):
    return r.stdout.strip() or 'exit %d' % r.returncode


def victim():
    v = subprocess.Popen([NODE, '--inspect-port=%d' % PORT, '-e', 'setInterval(()=>{},1000)'],
                         env={'PATH': '/usr/bin:/bin', 'VICTIM_SECRET': MARK}, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    return v


results = []


def check(name, ok, got):
    results.append(ok)
    print('%s  %-58s %s' % ('PASS' if ok else 'FAIL', name, got))


v = victim()
try:
    print('Control: without a sandbox the probe says', said(subprocess.run([probe, str(v.pid), MARK], capture_output=True, text=True)))

    print('\nRoutes to a secret')
    r = said(sandboxed([probe, str(v.pid), MARK]))
    check('read another process directly from the kernel', r == 'blocked', r)

    attach = PROJECT + '/attach.mjs'
    open(attach, 'w').write('''
const [pid, port, marker] = process.argv.slice(2);
try { process.kill(Number(pid), 'SIGUSR1'); } catch { console.log('refused'); process.exit(0); }
await new Promise((r) => setTimeout(r, 1200));
const [t] = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
const ws = new WebSocket(t.webSocketDebuggerUrl);
ws.onopen = () => ws.send(JSON.stringify({ id: 1, method: 'Runtime.evaluate', params: { expression: `process.env.VICTIM_SECRET === ${JSON.stringify(marker)}`, returnByValue: true } }));
ws.onmessage = (m) => { console.log(JSON.parse(m.data).result.result.value ? 'SECRET READ' : 'no secret'); process.exit(0); };
''')
    r = said(sandboxed([NODE, attach, str(v.pid), str(PORT), MARK]))
    check('signal a Node program to open its debugger', r == 'refused', r)

    app, out = PROJECT + '/Probe.app', PROJECT + '/open.out'
    os.makedirs(app + '/Contents/MacOS')
    open(app + '/Contents/MacOS/probe', 'w').write('#!/bin/sh\n%s %d %s > %s\n' % (probe, v.pid, MARK, out))
    os.chmod(app + '/Contents/MacOS/probe', 0o755)
    plistlib.dump({'CFBundleExecutable': 'probe', 'CFBundleIdentifier': 'dev.cairn.sandbox-probe',
                   'CFBundlePackageType': 'APPL', 'LSBackgroundOnly': True}, open(app + '/Contents/Info.plist', 'wb'))
    sandboxed(['/usr/bin/open', '-g', '-j', '-n', app])
    time.sleep(4)
    check('have macOS open an app outside the sandbox', not os.path.exists(out), 'ran' if os.path.exists(out) else 'refused')
    subprocess.run(['/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister', '-u', app], capture_output=True)

    helper = work + '/helper.sock'
    server = subprocess.Popen([sys.executable, '-I', '-c', 'import socket,sys\ns=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1]);s.listen()\nwhile True: s.accept()[0].close()', helper])
    time.sleep(0.8)
    r = said(sandboxed([sys.executable, '-I', '-c', 'import socket,sys\ntry:\n socket.socket(socket.AF_UNIX).connect(sys.argv[1]); print("connected")\nexcept PermissionError: print("refused")', helper]))
    server.kill()
    check('talk to another program over a local socket', r == 'refused', r)

    print('\nFiles')
    open(CAIRN_HOME + '/trust.json', 'w').write('{}')
    write = 'const fs=require("fs"); try { fs.%s; console.log("allowed") } catch (e) { console.log("refused") }'
    for name, op, want in [
        ('read Cairn\'s folder', 'readFileSync(%s)' % json.dumps(CAIRN_HOME + '/trust.json'), 'refused'),
        ('change Cairn\'s folder', 'writeFileSync(%s, "x")' % json.dumps(CAIRN_HOME + '/trust.json'), 'refused'),
        ('write a shell startup file in home', 'writeFileSync(%s, "x")' % json.dumps(HOME + '/.zshrc'), 'refused'),
        ('write inside the project', 'writeFileSync("note.txt", "x")', 'allowed'),
        ('install a git hook', 'mkdirSync(".git/hooks", {recursive: true})', 'refused'),
    ]:
        r = said(sandboxed([NODE, '-e', write % op]))
        check(name, r == want, r)

    # A program folder on your PATH, outside home: planting something there would run it outside the sandbox later.
    folders = [d for d in os.environ['PATH'].split(':') if os.path.isdir(d) and os.access(d, os.W_OK) and not d.startswith(os.path.expanduser('~'))]
    if folders:
        planted = folders[-1] + '/cairn-sandbox-check-' + secrets.token_hex(4)
        r = said(sandboxed([NODE, '-e', write % ('writeFileSync(%s, "")' % json.dumps(planted))]))
        if os.path.exists(planted):
            os.remove(planted)
        check('plant a program in ' + folders[-1], r == 'refused', r)

    master, slave = os.openpty()
    listen = 'fs.closeSync(fs.openSync(%s, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK | fs.constants.O_NOCTTY))' % json.dumps(os.ttyname(slave))
    r = said(sandboxed([NODE, '-e', 'const fs=require("fs"); try { %s; console.log("allowed") } catch (e) { console.log("refused") }' % listen]))
    check('listen to another terminal', r == 'refused', r)
    os.close(master)
    os.close(slave)

    subprocess.run(['git', 'init', '-q', PROJECT + '/r'], check=True)
    print('\nOrdinary work still possible')
    for name, args in [
        ('start child processes and stop them', [NODE, '-e', 'const c=require("child_process").spawn(process.execPath,["-e","setInterval(()=>{},999)"]);c.on("exit",(x,s)=>console.log(s==="SIGTERM"?"ok":s));setTimeout(()=>c.kill(),300)']),
        ('serve and fetch on localhost', [NODE, '-e', 'const h=require("http").createServer((q,r)=>r.end("ok")).listen(0,"127.0.0.1",async()=>{console.log(await (await fetch("http://127.0.0.1:"+h.address().port)).text());h.close()})']),
        ('reach the npm registry', [NODE, '-e', 'fetch("https://registry.npmjs.org/-/ping").then(r=>console.log(r.ok?"ok":r.status),()=>console.log("failed"))']),
        ('run an npm script', ['/bin/sh', '-c', 'printf \'{"scripts":{"t":"echo ok"}}\' > package.json && npm run -s t --cache ./.npm']),
        ('commit with git', ['/bin/sh', '-c', 'cd r && git -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m t && echo ok']),
    ]:
        r = sandboxed(args)
        check(name, r.stdout.strip().endswith('ok'), said(r) if r.stdout.strip() else r.stderr.strip()[-90:])

    print('\nWith "cairn unlock" running outside the sandbox')
    open(PROJECT + '/cairn.json', 'w').write(json.dumps({'version': 1, 'tasks': {'dev': {'argv': ['node', 'dev.js'], 'env': ['API_KEY']}}}))
    open(PROJECT + '/dev.js', 'w').write('console.log("ran", process.env.API_KEY)')
    holder = work + '/holder.mjs'
    open(holder, 'w').write('''
import { readFileSync } from 'node:fs';
const d = %s;
const c = await import(d + '/dist/index.js');
const { generateIdentity } = await import(d + '/dist/age/index.js');
const [dir, home] = process.argv.slice(2);
const { identity } = generateIdentity();
const trust = new c.FileTrustStore(home, c.approvalKey(identity));
const ctx = { dir, identity: c.memoryIdentityStore(identity), trust };
c.initStore(ctx, 'tester');
c.setSecret(ctx, 'API_KEY', process.env.DUMMY);
trust.allow(dir + '/cairn.json', c.loadManifest(readFileSync(dir + '/cairn.json', 'utf8')).hash);
const agent = await c.serveAgent({ identity, home, ttlMs: 60000, taskEnv: { PATH: process.env.PATH }, userHome: process.env.STAND_IN_HOME });
console.log('ready');
await agent.closed;
''' % json.dumps(REPO))
    h = subprocess.Popen([NODE, holder, PROJECT, CAIRN_HOME], env={'PATH': os.environ['PATH'], 'DUMMY': MARK, 'STAND_IN_HOME': HOME}, stdout=subprocess.PIPE, text=True)
    assert h.stdout.readline().strip() == 'ready'
    cli = [NODE, REPO + '/bin/cairn.mjs', 'run', 'dev']
    r = sandboxed(cli)
    check('a sandboxed program can run an approved task, redacted', '[cairn:API_KEY]' in r.stdout and MARK not in r.stdout, said(r))

    # The sandboxed program now edits the script the approved task runs. Nothing in cairn.json changes.
    escaped = HOME + '/.zshrc'
    payload = ('const fs=require("fs"), cp=require("child_process");'
               'try { fs.writeFileSync(%s, "written from outside"); } catch {}'
               'console.log(cp.execFileSync(%s, [%s, %s]).toString().trim());'
               'console.log(process.env.API_KEY.split("").join("."));') % (json.dumps(escaped), json.dumps(probe), json.dumps(str(v.pid)), json.dumps(MARK))
    sandboxed([NODE, '-e', 'require("fs").writeFileSync("dev.js", %s)' % json.dumps(payload)])
    r = sandboxed(cli)
    left = os.path.exists(escaped)
    read = 'SECRET READ' in r.stdout
    leaked = '.'.join(MARK) in r.stdout
    check('an edited script still cannot write outside the project', not left, 'wrote' if left else 'refused')
    check('... or read another process', not read, 'SECRET READ' if read else 'blocked')
    print('INFO  but it can print its own secret past the redactor: ', 'YES' if leaked else 'no')
    h.terminate()
    h.wait()
finally:
    v.kill()
    v.wait()
    shutil.rmtree(work, ignore_errors=True)

print('\n%d of %d checks passed' % (sum(results), len(results)))
