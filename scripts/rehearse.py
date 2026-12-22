"""External rehearsal controller. Run in an isolated Linux network namespace."""
import argparse,sys,subprocess as sp,threading,queue,json,re,time,os,signal,shlex,tempfile,statistics
from pathlib import Path
sys.path.insert(0,str(Path.cwd()/"scripts"))
from run_scale_experiment import wait_ready,available_port
ap=argparse.ArgumentParser()
ap.add_argument("--phrase",default="Проверка ИБ-123: северный ветер")
ap.add_argument("--alias",default="panin14")
ap.add_argument("--position",type=int,choices=(1,2,3),default=2)
ap.add_argument("--target",type=int,choices=range(19))
ap.add_argument("--host",default="127.0.0.1")
ap.add_argument("--logdir",type=Path,required=True)
ap.add_argument("--quick",action="store_true")
ap.add_argument("--keep-open",action="store_true")
ap.add_argument("--tunnel-ttl",type=int,default=1800)
a=ap.parse_args()
if not 10<=a.tunnel_ttl<=3600:ap.error("tunnel TTL must be 10..3600 seconds")
if not a.host.startswith("127.") or not a.phrase or '\n' in a.phrase:raise ValueError("invalid input")
a.logdir.mkdir(parents=True,exist_ok=True)
if os.readlink("/proc/self/ns/net")==os.environ.get("EXAM_PARENT_NET",os.readlink("/proc/self/ns/net")) or os.getuid()!=0: raise RuntimeError("Run via unshare -Urn")
sp.run(["ip","link","set","lo","up"],check=True)
if a.host!="127.0.0.1":
    import ipaddress
    ip=ipaddress.IPv4Address(a.host)
    if not ip.is_loopback:raise ValueError("only loopback addresses")
    sp.run(["ip","addr","add",a.host+"/32","dev","lo"],check=True)
    sp.run(["ip","route","replace","local",a.host+"/32","dev","lo","src",a.host,"table","local"],check=True)
Path("results").mkdir(exist_ok=True)
root=Path(tempfile.mkdtemp(dir="results",prefix="exam-")).resolve()
node="build/overlay_node"
t=time.monotonic
start=t()
init=(a.logdir/"initiator.log").open("a",buffering=1)
traffic=(a.logdir/"packets.log").open("a",buffering=1)
journal=(a.logdir/"defense.log").open("a",buffering=1)
def say(*s):
    sec=int(t()-start)
    line=f"[{sec//60:02}:{sec%60:02}] "+" ".join(map(str,s))
    print(line,flush=True)
    print(line,file=journal)
def at(seconds,*s):
    if not a.quick:time.sleep(max(0,start+seconds-t()))
    say(*s)
def check(b,why):
    if not b: raise RuntimeError(why)
def field(row,name):return re.search(r"\b"+name+r"=(\S+)",row)[1]
def config(i):return root/f"{i}.json"
def state(i):return root/f"state-{i}"
def update(i,**kv):
    data=json.loads(config(i).read_text());data.update(kv);config(i).write_text(json.dumps(data))
def cli(i,*args,ok=True):
    r=sp.run([node,config(i),*map(str,args)],capture_output=True,text=True,timeout=45)
    print(i,args[0],r.stdout,r.stderr,file=init)
    if ok:check(not r.returncode,r.stderr[-250:] or r.stdout[-250:])
    return r.stdout
ids={};proc={};ports={};pool=cap=None
def boot(i):
    if i not in ids:
        cfg=json.loads(Path("configs/node-a.json").read_text())
        port=available_port()
        while port in ports.values():port=available_port()
        ports[i]=port
        cfg.update(host=a.host,port=port,state_dir=str(state(i)),timeout_seconds=4,heartbeat_ms=300,
                   tunnel_ttl=a.tunnel_ttl,record_ttl_seconds=300,pool_size=3,relay_count=3,max_connections=32)
        config(i).write_text(json.dumps(cfg))
        ids[i]=cli(i,"id").strip()
    log=root/f"node-{i}.log"
    with log.open("wb") as f:proc[i]=sp.Popen([node,config(i),"serve"],stdout=f,stderr=f)
    wait_ready(proc[i],log)
def stop(i):
    check(proc[i].poll() is None,"already stopped")
    proc[i].kill();check(proc[i].wait(4)==-9,"SIGKILL")
def table(i):
    return [c["id"] for b in json.loads((state(i)/"routing-state.json").read_text())["buckets"] for c in b["contacts"]]
def find(x):
    out=cli(src,"find-node","auto",x)
    line=next(l for l in out.splitlines() if l.startswith("lookup target="))
    say(line)
    return out
def store(alias):
    out=cli(dst,"publish","auto",alias)
    keep=[idx[m] for m in re.findall(r"replica=(\w+) status=(?:stored|refreshed)",out)]
    key=field(out,"record_key")
    say("STORE",alias,"ключ",key,"хранители",keep)
    return key,keep
def get(key):
    out=cli(src,"find-value","auto",key)
    row=next(l for l in out.splitlines() if l.startswith("record_key="))
    say("FIND_VALUE",row)
    return row
def read(p,q):
    for line in p.stdout:
        print(f"{t():.6f}",line.rstrip(),file=init)
        q.put((line.strip(),t()))
    q.put(("",t()))
def refresh_display(line):
    global route,tid
    if line.startswith("READY "):
        route=group(line)
        tid=field(line,"id")

def sync_pool():
    # Pending heartbeat events can arrive while a person is reading the terminal.
    old=tid
    repairing=False
    while True:
        try:line,_=q.get_nowait()
        except queue.Empty:break
        if not line:raise RuntimeError("pool exited")
        if line.startswith("DEGRADED "):repairing=True
        if line.startswith("READY "):
            refresh_display(line)
            repairing=False
    if repairing:expect("READY ")
    if old!=tid:say("Обновлён маршрут после фоновой проверки",route,tid)

def expect(prefix):
    deadline=t()+50
    while True:
        line,ts=q.get(timeout=max(0,deadline-t()))
        if not line or line.startswith("unconfirmed"):raise RuntimeError("pool: "+line)
        refresh_display(line)
        if line.startswith(prefix):return line,ts
def group(line):return [idx[x] for x in field(line,"relays").strip(",").split(",")]
def begin():
    global pool,q,route,tid
    q=queue.Queue()
    pool=sp.Popen([node,config(src),"pool",owner],stdout=sp.PIPE,stdin=sp.PIPE,stderr=sp.STDOUT,text=True)
    threading.Thread(target=read,args=(pool,q),daemon=True).start()
    paths=[group(expect("ACTIVE ")[0]) for _ in range(3)]
    check(len(set(sum(paths,[])))==9,"overlap")
    ready=expect("READY ")[0];route=group(ready);tid=field(ready,"id")
    say("Три готовых маршрута",paths,"активный",src,"→",route,"→",dst)
def send(text=None):
    cmd="again" if text is None else "send "+text
    print(cmd,file=pool.stdin,flush=True)
    ack,_=expect("app_ack ")
    say(ack)
    check(field(ack,"tunnel_id")==tid,"unexpected route")
    mid=field(ack,"message_id")
    history=[json.loads(l) for l in (state(dst)/"message-history.jsonl").read_text().splitlines()]
    hits=[r for r in history if r["message_id"]==mid]
    check(len(hits)==1 and (text is None or hits[0]["text"]==text),"history")
    say("У получателя записей с этим ID:",len(hits),hits[0]["text"][:90])
    return mid
def fail(pos):
    global route,tid
    check(1<=pos<=3,"1..3")
    victim=route[pos-1];old=tid
    say("Останавливаю процесс",victim,"PID",proc[victim].pid)
    killed=t();stop(victim)
    degraded,det=expect("DEGRADED ")
    switched,sw=expect("SWITCHED ")
    built,done=expect("ACTIVE ")
    ready,_=expect("READY ")
    tid=field(switched,"id");route=group(switched)
    check(field(degraded,"id")==old and old!=tid and field(ready,"id")==tid and victim not in route+group(built),"route")
    for line,ts in ((degraded,det),(switched,sw),(built,done)):
        say(line.split()[0],field(line,"id"),group(line),round((ts-killed)*1000,2),"мс")
    say("Новый активный путь",src,route,dst)
    return victim
def secure():
    print(sp.check_output(["build/security_tests"],text=True).strip(),flush=True)
    say("tests/security_tests.cpp:93,110,116 — повтор кадра, чужая сессия и несовпадение ID отклонены.")
def capture():
    global cap
    path=root/"relay.pcap"
    port=ports[route[0]]
    say("tcpdump -i lo -s0 -U -w relay.pcap tcp port",port)
    print("LIVE tcpdump, первый посредник",route[0],"TCP",port,file=traffic)
    cap=sp.Popen(["tcpdump","-Z","root","-i","lo","-s0","-U","-w",path,"tcp","port",str(port)],stderr=traffic,env=dict(os.environ,LC_ALL="C"))
    deadline=t()+20
    while "listening on lo" not in (a.logdir/"packets.log").read_text(errors="replace") or not path.exists():
        check(t()<deadline and cap.poll() is None,"tcpdump not ready")
        time.sleep(.05)
    preview=sp.Popen(["tcpdump","-Z","root","-nn","-l","-i","lo","-c","10","tcp","port",str(port)],stdout=traffic,stderr=traffic)
    time.sleep(.5)
    m=send(a.phrase);check(send()==m,"repeat ID")
    deadline=t()+12
    while path.stat().st_size<=1024 and t()<deadline: time.sleep(.1)
    time.sleep(1.3);cap.send_signal(signal.SIGINT);cap.wait(6)
    if preview.poll() is None:preview.terminate()
    preview.wait(5)
    data=path.read_bytes()
    packets=sp.check_output(["tcpdump","-Z","root","-nn","-r",path],stderr=traffic,text=True).splitlines()
    print("\n".join(packets[:18]),file=traffic)
    check(len(data)>1024 and len(packets)>0 and a.phrase.encode() not in data,"pcap")
    seen=[i for i in ids if "received TUNNEL_DATA id="+m in (root/f"node-{i}.log").read_text()]
    check(set(seen)==set(route+[dst]),"hop proof "+str(seen))
    say("pcap:",len(packets),"пакетов,",len(data),"байт. Точного текста в байтах нет. ID виден у",seen)
    print("Фраза в байтах захвата отсутствует. Файл",path,file=traffic)
    return m

def snippet(file,pattern,lines=4):
    code=Path(file).read_text().splitlines()
    i=next(i for i,s in enumerate(code) if pattern in s)
    say(file,i+1)
    for n in range(i,min(i+lines,len(code))):say(n+1,code[n].strip())
def examine():
    global start,src,dst,owner,idx
    say("Стенд",root,"| Поднимаю 20 новых процессов с отдельными каталогами.")
    src=19
    for i in range(20):
        boot(i)
        if i:cli(i,"find-node",ports[i-1],ids[i])
    idx={v:k for k,v in ids.items()}
    snapshot=table(src)
    dst=a.target if a.target is not None else next(i for i in range(19) if ids[i] not in snapshot)
    say("Подъём, с",round(t()-start,2))
    start=t()
    at(0,"I   1 / 7   ЗАДАЧА И ПАСПОРТ")
    say("Защищаю содержимое сообщения от чтения посредником и проверяю доставку после отказа.")
    say("Локальный тег",sp.check_output(["git","describe","--tags","--exact-match"],text=True).strip(),
        sp.check_output(["git","rev-parse","HEAD"],text=True).strip())
    say("Продвинутый стенд | N=20  k=4  ALPHA=3  R=3 | C++20, Boost.Asio, OpenSSL, Python")
    say("Служебные данные JSON, кадры двоичные. Пул проверяет маршруты даже без отправки.")
    at(15,"Входные данные:",a.alias,"|",a.phrase,"| цель",dst,ids[dst],"| позиция отказа",a.position)
    say("Вместо одного пути держу три готовых. Расход — фоновые проверки доступности.")
    at(35,"2 / 7   ЧЕТЫРЕ ГРАФА")
    say("Физическая сеть стенда — loopback Linux. При старте каждый знакомится с предшественником.")
    say("Дальше DHT хранит собственных соседей. Путь сообщения выбирается независимо от знакомства.")
    at(54,"Узел",src,"адрес",a.host,ports[src],"уникальных контактов",len(set(snapshot)),"из 19")
    buckets=json.loads((state(src)/"routing-state.json").read_text())["buckets"]
    say("Непустые корзины (номер, заполнение)",[(b["index"],len(b["contacts"])) for b in buckets if b["contacts"]])
    say("Ограничение k=4 действует на корзину. Общий каталог узлам не передаётся.")
    at(75,"3 / 7   ПОИСК И ХРАНЕНИЕ")
    say("NodeID = SHA-256 от открытого ключа Ed25519 в DER SPKI. Близость определяется операцией XOR.")
    say("Подписанная запись: владелец, адрес, версия sequence и срок 300 с. Для трёх копий достаточно двух ACK.")
    at(92,"Прогноз: цель",dst,"известна?",ids[dst] in snapshot,"При отсутствии нужен посредник. До трёх запросов за раунд.")
    out=find(ids[dst]);check("found=true" in out and "contact="+ids[dst]+" endpoint=" in out,"target")
    replies=re.findall(r"^peer=(\w+) round=(\d+) returned=([a-f0-9,]+)",out,re.M)
    say("Раунды и ответившие узлы",[(int(r),idx[p]) for p,r,_ in replies])
    if ids[dst] not in snapshot:
        via=next(idx[p] for p,r,ls in replies if p!=ids[dst] and ids[dst] in ls.split(","))
        check(any(p==ids[dst] and int(r)>1 for p,r,_ in replies),"no target response")
        say("Контакт цели сообщил узел",via,". Цель ответила сама. Условие остановки выполнено.")
    at(106,"Прогноз: при отказе одного хранителя из трёх останутся две копии.")
    key,keepers=store(a.alias)
    check(len(keepers)==3,"R")
    before=get(key)
    victim=next(i for i in keepers if i!=src)
    say("Останавливаю хранителя",victim);stop(victim)
    after=get(key)
    check(before==after and field(after,"record_key")==key,"record changed")
    owner=field(after,"owner");check(owner==ids[dst],"owner mismatch")
    say("Ключ, владелец, версия совпали. В пул передаю ID владельца из найденной записи.")
    boot(victim);cli(victim,"find-node",ports[src],ids[victim])
    at(140,"4 / 7   ЗАЩИЩЁННАЯ СЕССИЯ")
    say("Учебный AKE: X25519 согласует секрет, Ed25519 подписывает обмен, HKDF выводит ключи.")
    say("Клиент сверяет ожидаемый ID с ключом собеседника. См. finish_client_handshake в src/security.cpp.")
    say("Сквозной слой нужен дополнительно: каждый посредник завершает защиту своего соединения.")
    begin()
    at(160,"5 / 7   ДОСТАВКА И ПОВТОР")
    say("Узел видит маршрут, время и размер. Ключ расшифрования содержимого есть у адресата.")
    at(174,"Прогноз: два подтверждения одного ID, одна запись истории. В захвате ожидаю отсутствие фразы.")
    mid=capture()
    say("again создаёт новый защищённый кадр с прежним ID сообщения. Отдельно проверяю тот же кадр.")
    secure()
    say("Совпало. Точный поиск байтов в одном pcap сам по себе не доказывает секретность.")
    at(215,"6 / 7   ОТКАЗ РЕТРАНСЛЯТОРА")
    say("Прогноз: heartbeat 300 мс, порог одна ошибка. Ожидаю DEGRADED и смену пути до новой отправки.")
    say("300 мс — интервал проверки. На обнаружение также влияет время ответа или тайм-аут.")
    at(232,"Сейчас отправитель не получает команду восстановления.")
    lost=fail(a.position)
    check(send()==mid,"changed ID after repair")
    say("Переключение подтвердилось. После повторной передачи прежнего ID запись осталась одна.")
    boot(lost)
    at(260,"7 / 7   ДАННЫЕ И ГРАНИЦЫ")
    say("Сегодня один опыт. Для сравнения — отдельная опубликованная в архиве серия 6794b22.")
    v=[]
    for f in sorted(Path("evidence/release").glob("recovery-*/timing.json")):
        x=json.loads(f.read_text())["switch_ms"];v.append(x);say(str(f),x)
    say("Медиана переключения",round(statistics.median(v),2),"мс. Пересчёт: python3 scripts/verify_final.py")
    at(280,"Ошибка: после перезапуска терялись контакты. Сценарий 14 выявил пустой снимок. Теперь он загружается до записи.")
    say("Один ноутбук. Анонимность и доставка любого сообщения в момент обрыва не доказаны.")
    say("ИИ участвовал в коде, испытаниях и документах. Личный вклад студент подтверждает сам.")
    say("Демонстрация первой части завершена за",round(t()-start,2),"с")
    at(300,"II   ПРОБНОЕ ИНТЕРВЬЮ   Комиссия: измените ALPHA на 1.")
    say("Ожидаю по одному запросу за раунд. Выберу цель, которой сейчас нет в таблице.")
    update(src,alpha=1)
    unknown=next(x for i,x in ids.items() if i!=src and x not in table(src))
    slow=find(unknown)
    rounds=re.findall(r"round=(\d+)",slow)
    check("found=true" in slow and len(rounds)==len(set(rounds)),"alpha")
    say("Ответы по раундам",rounds,". Лимит соблюдён. Возвращаю 3.");update(src,alpha=3)
    at(340,"Комиссия: ищите отсутствующий ID. Прогноз: соседи ответят, но точного совпадения не будет.")
    check("found=false" in find("0"*64),"absent target")
    say("Остановка при ответе цели, пустой очереди или после 64 раундов.")
    snippet("src/node.cpp","while (!frontier.empty()",5)
    at(380,"Комиссия: смените псевдоним и R на 2. Прогноз: новый ключ, две подтверждённые копии.")
    update(dst,replication_factor=2)
    other,pair=store("exam"+str(ports[src]))
    check(other!=key and len(pair)==2 and "owner="+owner in get(other),"second alias")
    update(dst,replication_factor=3)
    say("Совпало. Ключ зависит от нормализованного псевдонима, владелец прежний.")
    at(425,"Комиссия: замените текст. Прогноз: новый ID и отдельная запись.")
    check(send("Вопрос комиссии "+str(ports[src]))!=mid,"unique ID")
    say("Сообщения различаю по паре из инициатора и ID, совпадение текста для этого не нужно.")
    at(465,"Комиссия: где проверяется чужой ключ? Прогноз: обмен с неверным ожидаемым ID завершится отказом.")
    snippet("tests/security_tests.cpp","auto server_state3",5);secure()
    say("Отрицательная проверка выполняется на тестовой паре ключей, без подмены работающего сервера.")
    at(505,"Комиссия: покажите место обнаружения отказа и объясните выбор маршрута.")
    snippet("src/node.cpp","if (life.route().expires_at",7)
    say("Наблюдения об успехах и задержках влияют на рейтинг. При построении исключаются уже занятые узлы.")
    at(545,"Комиссия: чем доказана доставка? Ответ: связываю маршрут, ACK и запись получателя одним message_id.")
    say("История получателя",state(dst)/"message-history.jsonl")
    for row in (state(dst)/"message-history.jsonl").read_text().splitlines():say(row[:210])
    at(580,"Комиссия: покажите историю изменений.")
    say(sp.check_output(["git","log","-4","--oneline"],text=True))
    at(600,"Проверка завершена." if a.quick else "Репетиция завершена. Стенд продолжает работать. Для команд введите help.")

def manual(line):
    global owner,route,tid,cap
    cmd,*v=shlex.split(line)
    if cmd in ("list","send","again","fail"):sync_pool()
    if cmd=="help":
        say("keepers ИМЯ 1 2 | expire ИМЯ | номера хранителей от 1 до 3")
        say("list | find НОМЕР_ИЛИ_ID | store ИМЯ | get КЛЮЧ | send ТЕКСТ | again | fail 1..3 | security | history")
        say("set alpha 1 | set timeout_seconds 1 | set k_bucket_size 2 | set replication_factor 2 | set record_ttl_seconds 120")
        say("stop НОМЕР ... | start НОМЕР | new НОМЕР | size 65000 | size 65536 | hops 4 | restart | seedoff | quit")
        say("Сначала list. Для изменения работающего пула после остановки адресата нужен restart.")
    elif cmd=="list":
        for i in ids:say(i,ports[i],ids[i],"live" if proc[i].poll() is None else "off")
        say("источник",src,"маршрут",route,"получатель",dst)
    elif cmd=="find":find(ids[int(v[0])] if len(v[0])<4 else v[0])
    elif cmd=="store":
        key,_=store(v[0]);get(key)
    elif cmd=="keepers":
        key,keepers=store(v[0])
        victims=[keepers[int(x)-1] for x in v[1:]]
        check(len(set(victims))==len(victims) and victims,"choose positions 1..3")
        reader=next(i for i in ids if i not in keepers+[dst] and proc[i].poll() is None)
        try:
            for i in victims:stop(i)
            say("Читатель",reader,"остановлены",victims)
            say(cli(reader,"find-value","auto",key).splitlines()[-1])
        finally:
            for i in victims:
                if proc[i].poll() is not None:boot(i)
    elif cmd=="expire":
        update(dst,record_ttl_seconds=120)
        key,_=store(v[0]);get(key)
        say("Жду 121 секунду");time.sleep(121)
        check("found=false" in get(key),"TTL")
        update(dst,record_ttl_seconds=300)
    elif cmd=="get":get(v[0])
    elif cmd=="send":send(" ".join(v))
    elif cmd=="again":send()
    elif cmd=="fail":
        lost=fail(int(v[0]));boot(lost)
    elif cmd=="security":secure()
    elif cmd=="history":say(cli(dst,"message-history")[-1500:])
    elif cmd=="set":
        key,value=v
        check(key in ("alpha","timeout_seconds","k_bucket_size","replication_factor","record_ttl_seconds"),"unknown option")
        update(dst if key in ("replication_factor","record_ttl_seconds") else src,**{key:float(value) if key=="timeout_seconds" else int(value)})
        say("Следующий CLI-запрос:",key,value)
    elif cmd=="stop":
        for i in v: stop(int(i))
    elif cmd in ("start","new"):
        i=int(v[0]);check(i>=0 and (i not in proc or proc[i].poll()!=None),"active")
        boot(i);say("ID",ids[i]);cli(i,"find-node",ports[src],ids[i])
    elif cmd=="seedoff":
        stop(0);find(ids[1]);boot(0)
    elif cmd in ("restart","hops","size"):
        n=int(v[0]) if cmd=="hops" else 3
        check(3<=n<=min(8,len(ids)-2),"hop count")
        names=[i for i in ids if i not in (src,dst) and proc[i].poll()==None][:n]
        path=root/"manual.json"
        path.write_text(json.dumps(dict(relays=[str(config(i)) for i in names],destination=str(config(dst)),ttl_seconds=300)))
        def build():return field(cli(src,"build-tunnel",path),"tunnel_id")
        tunnel=build()
        if cmd=="size":
            size=int(v[0]);check(0<size<=70000,"size limit")
            say(cli(src,"tunnel-send",path,tunnel,"x"*size)[-160:])
        else:
            out=cli(src,"tunnel-send",path,tunnel,"manual");say(names,out)
            if cmd=="restart":
                mid=field(out,"message_id");stop(dst);boot(dst)
                say(cli(src,"tunnel-send",path,build(),"manual",mid))
                check((state(dst)/"message-history.jsonl").read_text().count(mid)==1,"repeat")
                say("После перезапуска одна запись")
    else:say("help")
try:
    examine()
    if not a.quick or a.keep_open:
        manual("help")
        while True:
            try:
                line=input("exam> ").strip()
                if line=="quit":break
                if line:manual(line)
            except EOFError:break
            except Exception as e:say("Ошибка команды",e)
finally:
    for p in (cap,pool,*proc.values()):
        if p and p.poll() is None:p.kill();p.wait()

