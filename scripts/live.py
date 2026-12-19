"""Local loopback defense lab. Each invocation gets independent node state."""
import argparse, json, os, re, shlex, socket, subprocess as sp, tempfile, time
from pathlib import Path

os.chdir(Path(__file__).resolve().parents[1])
ap = argparse.ArgumentParser()
ap.add_argument('--test', action='store_true')
ap.add_argument('--host', default='127.0.0.1')
ap.add_argument('--port', type=int, default=21000)
args = ap.parse_args()
if not args.host.startswith('127.') or not 1024 <= args.port <= 65509:
    ap.error('Use a loopback address and a base port from 1024 to 65509')
socket.inet_pton(socket.AF_INET, args.host)
Path('results').mkdir(exist_ok=True)
root = Path(tempfile.mkdtemp(dir='results', prefix='live-')).resolve()
base = json.loads(Path('configs/node-a.json').read_text())
procs, ids, cfg = {}, {}, {}
primary, backup = 'bcd', 'fgh'
route = root/'route.json'
seed, key, tid, mid, phrase = 's', '', '', '', ''

def path(n):
    return root/f'{n}.json'

def call(n, *cmd):
    result = sp.run(['build/overlay_node', path(n), *map(str, cmd)],
                    text=True, capture_output=True, timeout=60)
    if result.stderr:
        print(result.stderr[-500:])
    if result.returncode:
        raise RuntimeError(f'{n} {cmd[0]} failed: {result.stdout[-300:]}')
    return result.stdout.strip()

def stop(n):
    p = procs.pop(n)
    p.terminate()
    try:
        p.wait(2)
    except sp.TimeoutExpired:
        p.kill()
        p.wait()

def start(n):
    if not re.fullmatch('[a-z]', n) or n in procs:
        raise ValueError('Choose an inactive letter a-z')
    cfg.setdefault(n, dict(base, host=args.host, port=args.port+ord(n)-96, state_dir=str(root/n)))
    path(n).write_text(json.dumps(cfg[n]))
    ids[n] = call(n, 'id')
    log = root/f'{n}.log'
    with log.open('w') as f:
        procs[n] = sp.Popen(['build/overlay_node', path(n), 'serve'], stdout=f, stderr=f)
    for _ in range(100):
        if procs[n].poll() is not None:
            raise RuntimeError(log.read_text())
        if 'listening on' in log.read_text():
            return
        time.sleep(.05)
    raise RuntimeError(f'start timeout: {log}')

def port(n):
    return cfg[n]['port']

def join(n):
    call(n, 'find-node', port(seed), ids[n])

def build():
    global tid, route
    route = root/'route.json'
    route.write_text(json.dumps(dict(relays=[str(path(i)) for i in primary],
        fallback_relays=[str(path(i)) for i in backup], destination=str(path('e')), ttl_seconds=900)))
    out = call('a', 'build-tunnel', route)
    tid = out.split()[0].split('=')[1]
    print(primary, '-> e | reserve', backup, out)

def send(msg, repeat=False):
    global mid, phrase, tid, route
    out = call('a', 'tunnel-send', route, tid, msg, *([mid] if repeat else []))
    print(out)
    mid = re.search(r'message_id=(\S+)', out)[1]
    phrase = msg
    if 'recovered=true' in out:
        tid = re.search(r' tunnel_id=(\S+)', out)[1]
        route = Path(out.split(' route=')[1])
    rows = [json.loads(x) for x in (root/'e/message-history.jsonl').read_text().splitlines()]
    hits = [x for x in rows if x['message_id']==mid and x['initiator_node_id']==ids['a']]
    if len(hits)!=1 or hits[0]['text']!=msg:
        raise RuntimeError('Unexpected delivery history')
    print('history entries for this ID:', len(hits))

def execute(line):
    global primary, backup, seed, key
    cmd, *v = shlex.split(line)
    if cmd=='list':
        for n in sorted(procs):
            print(n, port(n), ids[n])
    elif cmd=='buckets':
        d=json.loads((root/(v or ['a'])[0]/'routing-state.json').read_text())
        print(d['total_contacts'], [(b['index'],len(b['contacts'])) for b in d['buckets'] if b['contacts']])
    elif cmd=='find':
        print(call('a','find-node','auto',ids.get(v[0],v[0])))
    elif cmd=='store':
        out=call('e','publish','auto',v[0])
        key=re.search(r'record_key=(\w+)',out)[1]
        print(out)
        print('keepers:', [n for n,i in ids.items() if 'replica='+i+' status=stored' in out or 'replica='+i+' status=refreshed' in out])
    elif cmd=='get':
        out=call('a','find-value',port(v[0]) if v else 'auto',key)
        print(out)
        return 'owner='+ids['e'] in out
    elif cmd=='seed':
        if v[0] not in procs: raise ValueError('inactive')
        seed=v[0]
    elif cmd=='stop':
        for n in v: stop(n)
    elif cmd=='start':
        for n in v:
            start(n)
            if n!=seed: join(n)
            print(n, ids[n])
    elif cmd=='set':
        field, value = v
        limits={'alpha':(1,16),'k_bucket_size':(1,4),'replication_factor':(1,3),
                'record_ttl_seconds':(120,300),'timeout_seconds':(.001,600)}
        lo,hi=limits[field]
        x=float(value) if field=='timeout_seconds' else int(value)
        if not lo<=x<=hi: raise ValueError((lo,hi))
        for n in ('a','e'):
            cfg[n][field]=x
            path(n).write_text(json.dumps(cfg[n]))
        print('Next CLI calls a/e:',field,x)
    elif cmd=='route':
        p,b=v
        if min(len(p),len(b))<3 or len(set(p+b+'ae'))!=len(p+b)+2 or not set(p+b)<=procs.keys():
            raise ValueError('Use disjoint active paths, at least 3 relays each')
        primary,backup=p,b
        build()
    elif cmd=='build': build()
    elif cmd=='send': send(' '.join(v))
    elif cmd=='size': send('x'*int(v[0])) if 0<int(v[0])<=70000 else print('1..70000')
    elif cmd=='again' and mid: send(phrase,True)
    elif cmd=='restart' and mid:
        stop('e')
        start('e')
        join('e')
        build()
        send(phrase,True)
    elif cmd=='security': sp.run(['build/security_tests'],check=True)
    elif cmd=='fail':
        if str(path(v[0])) not in json.loads(route.read_text())['relays']: raise ValueError('inactive relay')
        stop(v[0])
        send(' '.join(v[1:]) or phrase)
    elif cmd=='expire':
        execute('set record_ttl_seconds 120')
        execute('store '+v[0])
        time.sleep(121)
        execute('get')
    else: print('list buckets find store get seed start stop set route build send size again restart security fail expire quit')

if __name__ == "__main__":
    try:
        print(root,flush=True)
        for n in 'sabcdefghijk': start(n)
        for n in 'abcdefghijk': join(n)
        print('tcpdump -i lo -s0 -U -w',root/'relay.pcap','tcp port',port('b'))
        print("Manual routes only. For autonomous failover use scripts/pool_demo.py OUTPUT --interactive")
        if args.test:
            execute('find e')
            execute('store test12')
            if not execute('get'): raise RuntimeError('DHT miss')
            execute('route bcdj fghk')
            execute('send Привет 42')
            execute('again')
            execute('restart')
            execute('fail c hello')
        else:
            while True:
                try:
                    line=input('live> ').strip()
                    if line=='quit': break
                    if line: execute(line)
                except EOFError: break
                except Exception as exc: print('ERROR:',exc)
    finally:
        for n in list(procs): stop(n)

