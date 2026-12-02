#!/usr/bin/env python3
"""Only run on the explicitly approved Ubuntu over public-key SSH; see --help.

The remote side takes the locally built fixed-target Go binary on stdin. No
third-party dependencies, production volumes, bridges, exposed ports or nft.
"""
import argparse
import ctypes
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack

IMAGE = 'sha256:e80381b169f548bf7eaeddcaffdd07332fdfb2ed78cdd163f26d2e034c3dc8f5'
TAG = 'local/db-relay-new-lab:20261202a'
D = ['/usr/bin/docker','--host','unix:///var/run/docker.sock']
SSH = ['ssh','-F','/dev/null','-T','-p','22622','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no','-o','BatchMode=yes','-o','PreferredAuthentications=publickey','-o','PasswordAuthentication=no','-o','KbdInteractiveAuthentication=no','-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','ConnectTimeout=5','root@192.168.10.10']
TARGETS = ['10.231.87.3:8101','10.231.87.4:8102']
SERVER = '10.231.87.2:7000'
BASE = '/api/dev-tunnels'


def need(ok, why):
    if not ok:
        raise RuntimeError(why)


def note(s):
    print(s, flush=True)


def cmd(argv, stage, **kwargs):
    p = sp.run(argv, stdout=sp.PIPE, stderr=sp.PIPE, timeout=15, check=False, **kwargs)
    if p.returncode:
        hints = ('permission denied', 'is not running', 'no such file or directory', 'resource temporarily unavailable', 'read-only file system', 'exec format error')
        diagnostic = next((h for h in hints if h.encode() in (p.stdout+p.stderr).lower()), 'no recognized diagnostic')
        raise RuntimeError(f'{stage}: exit {p.returncode} ({diagnostic})')
    return p.stdout.decode().strip()


def identity_ns(fd):
    return os.fstat(fd).st_ino


def in_ns(fd):
    need(identity_ns(fd) != os.stat('/proc/self/ns/net').st_ino, 'refusing current namespace')
    need(ctypes.CDLL(None).setns(fd, 0x40000000) == 0, 'cannot enter pinned network namespace')
    need(os.stat('/proc/self/ns/net').st_ino == identity_ns(fd), 'wrong namespace')


def worker(root, fd, chan, password):
    # The host client enters *only* the pinned network namespace; relinquish uid
    # and every ambient capability before HTTP. No access to the Docker socket.
    in_ns(fd)
    os.close(fd)
    os.chdir(root/'conf')
    os.setgroups([]); os.setgid(10001); os.setuid(10001)
    need(ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) == 0,'no_new_privs')
    headers = {'Content-Type':'application/json'}
    def api(path, body=None, status=200):
        c = http.client.HTTPConnection('127.0.0.1',18080,timeout=12)
        try:
            c.request('GET' if body is None else 'POST',path,None if body is None else json.dumps(body),headers)
            r = c.getresponse(); raw = r.read(100000); cookie = r.getheader('Set-Cookie')
            need(r.status == status, f'{path} HTTP {r.status} (expected {status})')
            if cookie: headers['Cookie'] = cookie.split(';')[0]
            return json.loads(raw)
        finally: c.close()
    def act(op, **kw): return api(BASE+'/'+op, kw)
    def control(op):
        chan.sendall(op.encode()); need(chan.recv(1) == b'1', 'controller failed '+op)
    def remote(n, path):
        c = http.client.HTTPConnection('10.231.87.2',18088,timeout=3)
        c.request('GET',path,headers={'Host':n+'.fixture.test'}); return c,c.getresponse()
    def ident(n, live):
        c,r = remote(n,'/identity')
        try:
            body = r.read(32768)
            need((r.status==200 and body==('target-'+n).encode()) if live else r.status==404,
                 f'{n} identity HTTP {r.status}, expected '+('unique marker' if live else '404'))
        finally: c.close()
    class Stream:
        def __init__(self,n):
            self.n=n; self.c,self.r=remote(n,'/stream'); self.i=0
            need(self.r.status==200, 'stream HTTP '+str(self.r.status)); self.next()
        def next(self):
            line=self.r.readline(32); need(line==f'{self.n}:{self.i:06d}\n'.encode(),f'{self.n} stream frame {self.i} mismatch'); self.i+=1
        def ended(self):
            started=time.monotonic()
            try:
                while time.monotonic()-started<4:
                    try: frame=self.r.readline(32)
                    except (ConnectionResetError,http.client.IncompleteRead): return
                    if not frame: return
                raise RuntimeError(self.n+' stream still alive')
            finally: self.c.close()
    def state(view,id): return next(p['state'] for p in view['projects'] if p['id']==id)
    for _ in range(50):
        try: api('/api/session'); break
        except ConnectionRefusedError: time.sleep(.10)
    api(BASE,status=401)
    csrf=api('/api/login',{'password':password})['csrfToken']
    api(BASE+'/enable',{},status=403)
    headers['X-CSRF-Token']=csrf
    for _ in range(50):
        view=api(BASE)
        if view['runnerAvailable'] and view['isolated']: break
        time.sleep(.1)
    need(view['runnerAvailable'] and view['isolated'] and not view['enabled'],'runner session not isolated/disabled')
    ids={}; drafts={}
    for i,n in enumerate('ab'):
        drafts[n]=dict(name=n,target=TARGETS[i],domain='',durationMinutes=1 if n=='a' else 3)
        p=act('save-project',**drafts[n]); ids[n]=next(x['id'] for x in p['projects'] if x['name']==n)
        r=act('probe',id=ids[n]); need(not r['enabled'] and state(r,ids[n])=='closed','probe registered tunnel')
        api(BASE+'/open',{'id':ids[n]},403)
    note('PASS anonymous 401; missing CSRF 403; two saved drafts and disabled probes; open denied 403')
    act('cert-generate'); api(BASE+'/cert-export',{'confirm':False},403)
    c=act('cert-export',confirm=True); need(set(c)=={'serverCert','caCert','serverKey'},'certificate export schema')
    token=secrets.token_hex(24)
    for filename,value in [('cert.pem',c['serverCert']),('key.pem',c['serverKey']),('frps.toml',f'bindAddr="10.231.87.2"\nbindPort=7000\nvhostHTTPPort=18088\nauth.token="{token}"\ntransport.tls.force=true\ntransport.tls.certFile="/fixture/cert.pem"\ntransport.tls.keyFile="/fixture/key.pem"\n')]:
        with open(filename,'x') as f: f.write(value)
        os.chmod(filename,0o400)
    control('F'); act('save-server',server=SERVER,token=token)
    for n in 'ab': act('save-project',**{**drafts[n],'domain':n+'.fixture.test','id':ids[n]})
    note('PASS direct-loopback confirmed certificate export; saved frps credentials and distinct vhosts')
    act('enable')
    for n in 'ab': act('open',id=ids[n]); ident(n,True)
    a,b=Stream('a'),Stream('b')
    for _ in range(7): a.next(); b.next()
    s=act('close',id=ids['a']); need(state(s,ids['a'])=='closed' and state(s,ids['b'])=='open','per-project close status')
    a.ended(); b.next(); b.next(); ident('a',False); ident('b',True)
    note('PASS concurrent real frpc/frps vhosts -> distinct target bytes; close A terminated A stream only; original B stream advanced')
    act('open',id=ids['a']); a=Stream('a'); b.next()
    s=act('disable'); need(not s['enabled'] and all(state(s,i)=='closed' for i in ids.values()),'disable status')
    a.ended(); b.ended(); ident('a',False); ident('b',False)
    note('PASS global disable terminated both pre-existing streams; both new HTTP requests returned 404')
    act('enable'); t=time.monotonic(); act('open',id=ids['a']); a=Stream('a')
    while time.monotonic()-t<57: a.next()
    need(state(api(BASE),ids['a'])=='open','closed too early'); ident('a',True)
    while time.monotonic()-t<66 and state(api(BASE),ids['a']) not in ('expired','closed'): time.sleep(.15)
    elapsed=time.monotonic()-t; s=api(BASE); result=state(s,ids['a'])
    need(58<=elapsed<66 and result in ('closed','expired') and s['enabled'] and s['isolated'],f'expiry {elapsed:.2f}s, state={result}, enabled={s["enabled"]}')
    a.ended(); ident('a',False)
    note(f'PASS one-minute expiry after {elapsed:.2f}s wall time, API state={result}; stream ended and new HTTP returned 404')
    act('open',id=ids['b']); b=Stream('b'); control('R'); b.ended()
    for _ in range(60):
        s=api(BASE)
        if s['runnerAvailable'] and not s['enabled'] and all(state(s,i)=='closed' for i in ids.values()): break
        time.sleep(.15)
    need(s['runnerAvailable'] and not s['enabled'] and state(s,ids['b'])=='closed','runner restart recovery'); ident('b',False)
    note('PASS runner restart interrupted B stream; session recovered disabled without reopening projects')


def remote_main(ui=False):
    need(os.geteuid()==0 and sys.platform=='linux','requires authorized Linux root'); os.umask(0o077)
    os.environ.clear(); os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C',HOME='/')
    need(cmd(D+['image','inspect','-f','{{.Id}} {{json (index .Config "Volumes")}}',TAG],'approved local image')==IMAGE+' null','unexpected image or anonymous volumes')
    with tempfile.TemporaryDirectory(prefix='dbtun-none-', dir='/run') as tmp, ExitStack() as cleanup:
        root=Path(tmp); ipc=root/'ipc'; policy=root/'policy'; conf=root/'conf'; data=root/'data'; target=Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix='dbtun-none-bin-',dir='/var/tmp')))/'target'
        for path in (ipc,ipc/'dev-tunnel',policy,conf,data): path.mkdir()
        for path in (ipc,policy): path.chmod(0o755)
        for path in (ipc/'dev-tunnel',conf,data): os.chown(path,10001,10001)
        password=(sys.stdin.buffer.read(64).decode() if ui else secrets.token_hex(32)); need(re.fullmatch('[0-9a-f]{64}',password),'fixture input'); auth=root/'auth'; auth.write_text(password); os.chown(auth,10001,10001); auth.chmod(0o400)
        # stdin contains only the local, offline-built static fixed target.
        raw=sys.stdin.buffer.read(16*1024*1024+1); need(len(raw)<=16*1024*1024 and raw.startswith(b'\x7fELF'),'invalid test target'); target.write_bytes(raw); target.chmod(0o555); del raw
        mounts=[(ipc,'/run/relay-updater',True),(ipc/'dev-tunnel','/run/dev-tunnel',False),(policy,'/policy',True),(conf,'/fixture',True),(data,'/data',False),(auth,'/fixture-login',True),(target,'/fixture-target',True)]
        if ui:
            handoff=root/'handoff'; handoff.mkdir(); os.chown(handoff,10001,10001); mounts.append((handoff,'/handoff',False))
        opts=['--pull=never','--network','none','--user','10001:10001','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges=true','--restart=no','--log-driver=none','--cpus=.5','--memory=192m','--memory-swap=192m','--pids-limit=96','--no-healthcheck','--dns=127.0.0.1']
        for src,dst,ro in mounts: opts+=['--mount',f'type=bind,src={src},dst={dst}'+(',readonly' if ro else '')]
        for env in ['GOMAXPROCS=1','GOMEMLIMIT=28MiB','LISTEN_ADDR=127.0.0.1:18080','APP_DATA_DIR=/data','ADMIN_PASSWORD_FILE=/fixture-login','REDIS_ADDR=','ONLINE_UPDATE_SOCKET=','RELAY_NETWORK_MODE=bridge','WEB_DIR=/app/web']: opts+=['-e',env]
        cid=cmd(D+['create',*opts,'--entrypoint','/app/db-relay',IMAGE],'create disposable capped container'); need(re.fullmatch('[0-9a-f]{64}',cid),'invalid cid')
        cleanup.callback(cmd,D+['rm','-f',cid],'remove disposable container')
        cmd(D+['start',cid],'start backend')
        pid=cmd(D+['inspect','-f','{{.State.Pid}}',cid],'get pid'); need(re.fullmatch('[1-9][0-9]*',pid),'backend exited')
        proc=Path('/proc')/pid; fd=os.open(proc/'ns/net',os.O_RDONLY); cleanup.callback(os.close,fd)
        need(identity_ns(fd)!=os.stat('/proc/self/ns/net').st_ino,'refusing host netns')
        need([x.split(':')[0].strip() for x in (proc/'net/dev').read_text().splitlines()[2:]]==['lo'],'not loopback-only')
        need(not (proc/'net/route').read_text().splitlines()[1:],'unexpected IPv4 route')
        ns=['/usr/bin/nsenter','--net=/proc/'+str(os.getpid())+'/fd/'+str(fd),'/usr/sbin/ip']
        for ip in ['10.231.87.2','10.231.87.3','10.231.87.4']: cmd(ns+['addr','add',ip+'/32','dev','lo'],'private lo alias')
        need(not cmd(ns+['-4','route','show','default'],'IPv4 route') and not cmd(ns+['-6','route','show','default'],'IPv6 route'),'default route')
        note('PASS isolated distinct pinned netns; lo only, three synthetic /32, no v4/v6 default; cpu=.5 memory=192MiB read-only/cap-drop/no-new-privs')
        note('UI assets (/app/web/index.html): '+('present' if (proc/'root/app/web/index.html').is_file() else 'not present'))
        server=''; last=0
        def renew():
            nonlocal last
            raw=json.dumps({'server':server,'targets':TARGETS}).encode(); f=policy/'policy.json'
            if not f.exists() or f.read_bytes()!=raw:
                new=policy/'policy.tmp'; new.write_bytes(raw); new.chmod(0o644); new.replace(f)
            new=policy/'proof.tmp'; new.write_text(json.dumps(dict(sha256=hashlib.sha256(raw).hexdigest(),expiresAt=int(time.time())+30))); new.chmod(0o644); new.replace(policy/'verified.json'); last=time.monotonic()
        renew()
        def start(*argv): cmd(D+['exec','-d',cid,*argv],'exec '+argv[0])
        for n in 'ab': start('/fixture-target',n)
        start('/app/tunnel-runner')
        parent,child=socket.socketpair(); cleanup.callback(parent.close)
        childpid=os.fork()
        if childpid==0:
            parent.close()
            try: worker(root,fd,child,password); os._exit(0)
            except BaseException as e:
                note('FAIL '+(str(e) if isinstance(e,RuntimeError) else type(e).__name__)); os._exit(1)
        child.close()
        reaped=False
        def stop_child():
            if not reaped:
                try: os.kill(childpid,signal.SIGKILL)
                except ProcessLookupError: pass
                os.waitpid(childpid,0)
        cleanup.callback(stop_child); parent.settimeout(.3); deadline=time.monotonic()+145
        while True:
            need(time.monotonic()<deadline,'fixture deadline')
            if time.monotonic()-last>7: renew()
            try: op=parent.recv(1)
            except socket.timeout: continue
            if not op: break
            if op==b'F':
                server=SERVER; renew(); start('/usr/local/bin/frps','-c','/fixture/frps.toml'); time.sleep(.3)
            elif op==b'R':
                # PIDFD pins the exact disposable process across identity check and signal.
                listing=cmd(D+['top',cid,'-eo','pid,comm'],'fixture processes')
                nums=[line.split()[0] for line in listing.splitlines()[1:] if line.split()[1:]==['tunnel-runner']]; need(len(nums)==1,'fixture runner identity')
                runner=Path('/proc')/nums[0]; pfd=os.pidfd_open(int(nums[0]))
                try:
                    need(os.stat(runner/'ns/net').st_ino==identity_ns(fd) and os.stat(runner/'ns/pid').st_ino==os.stat(proc/'ns/pid').st_ino and os.readlink(runner/'exe')=='/app/tunnel-runner','runner identity changed')
                    signal.pidfd_send_signal(pfd,signal.SIGKILL)
                finally: os.close(pfd)
                time.sleep(.3); start('/app/tunnel-runner')
            else: raise RuntimeError('invalid control request')
            parent.sendall(b'1')
        _,status=os.waitpid(childpid,0); reaped=True; need(status==0,'functional acceptance did not complete')
        if ui:
            need((proc/'root/app/web/index.html').is_file(),'UI bundle unavailable')
            start('/fixture-target','ui'); sock=handoff/'admin.sock'
            for _ in range(20):
                if sock.is_socket(): break
                time.sleep(.1)
            need(sock.is_socket(),'admin-only Unix socket unavailable')
            note('UI_SOCKET '+str(sock)); deadline=time.monotonic()+240
            while time.monotonic()<deadline:
                renew(); time.sleep(min(7,max(0,deadline-time.monotonic())))
    note('PASS disposable container and root-private fixture files removed')


def main():
    if sys.argv[1:] in (['--approved-remote-network-none'],['--approved-remote-network-none','--ui']):
        try: remote_main('--ui' in sys.argv)
        except Exception as e: sys.exit('FAIL '+(str(e) if isinstance(e,RuntimeError) else type(e).__name__))
        return
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--authorize-ubuntu-192-168-10-10-network-none',action='store_true',required=True); ap.add_argument('--ui-handoff',action='store_true',help='4 minute Mac-loopback handoff after acceptance'); args=ap.parse_args()
    here=Path(__file__).resolve()
    with tempfile.TemporaryDirectory(prefix='dbtun-none-build-') as tmp:
        binary=Path(tmp)/'target'; env={**os.environ,'GOTOOLCHAIN':'local','GO111MODULE':'off','GOWORK':'off','GOPROXY':'off','GOSUMDB':'off','GOENV':'off','CGO_ENABLED':'0','GOOS':'linux','GOARCH':'amd64'}
        sp.run(['go','build','-p','2','-trimpath','-ldflags=-s -w','-o',str(binary),str(here.parent/'tests/tunnel-none-target/main.go')],env=env,check=True)
        remote='exec /usr/bin/python3 -I -B -c '+shlex.quote(here.read_text())+' --approved-remote-network-none'
        if not args.ui_handoff:
            with binary.open('rb') as src: sys.exit(sp.run([*SSH,remote],stdin=src).returncode)
        with ExitStack() as stack:
            cred=Path(tmp)/'fixture-login'; payload=Path(tmp)/'input'; os.umask(0o077)
            cred.write_text(secrets.token_hex(32)); payload.write_bytes(cred.read_bytes()+binary.read_bytes())
            src=stack.enter_context(payload.open('rb')); remote_proc=stack.enter_context(sp.Popen([*SSH,remote+' --ui'],stdin=src,stdout=sp.PIPE,text=True))
            for line in remote_proc.stdout:
                if not line.startswith('UI_SOCKET '): note(line.rstrip()); continue
                sock=line.strip().split()[1]; need(re.fullmatch(r'/run/dbtun-none-[a-z0-9_]+/handoff/admin\.sock',sock),'unexpected handoff socket')
                with socket.socket() as temp:
                    temp.bind(('127.0.0.1',0)); port=temp.getsockname()[1]
                # This second public-key connection allows exactly one Mac-loopback listener.
                opts=SSH[:-1].copy(); j=opts.index('ClearAllForwardings=yes'); del opts[j-1:j+1]
                fp=sp.Popen([*opts,'-o','ExitOnForwardFailure=yes','-L',f'127.0.0.1:{port}:{sock}','-N',SSH[-1]],stdin=sp.DEVNULL,stderr=sp.DEVNULL)
                def stop_forward():
                    fp.terminate(); fp.wait(timeout=4)
                stack.callback(stop_forward)
                for _ in range(20):
                    try:
                        c=http.client.HTTPConnection('127.0.0.1',port,timeout=2); c.request('GET','/api/dev-tunnels'); r=c.getresponse(); need(r.status==401,'forwarded admin must require login'); c.close(); break
                    except (ConnectionRefusedError,ConnectionResetError,http.client.RemoteDisconnected): time.sleep(.15)
                else: raise RuntimeError('UI forwarding unavailable')
                note(f'UI_HANDOFF http://127.0.0.1:{port}/ login-file={cred} expires in <240s; anonymous admin API returned 401')
            sys.exit(remote_proc.wait())

if __name__=='__main__': main()
