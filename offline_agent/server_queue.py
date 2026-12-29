"""Parallel server queue for the original single-question agent."""
import json, os, shutil, subprocess, sys, time, uuid, tempfile
from pathlib import Path
from contextlib import contextmanager

@contextmanager
def results_lock(folder):
    """Serialize short read/merge/replace operations across panel and agent processes."""
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / ".results.lock").open("a+b") as handle:
        handle.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == "nt":
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


from agent import resolve_dep_chain
from review import accepted_review, same_question

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT/'offline_agent/logs/server_workers.json'

def read(path, default):
    return json.loads(path.read_text(encoding='utf-8')) if path.exists() else default

def save(path, value):
    tmp = path.with_name('.'+path.name+'.'+uuid.uuid4().hex)
    tmp.write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf-8')
    try:
        for i in range(30):
            try:
                os.replace(tmp,path)
                return
            except PermissionError:
                if i==29: raise
                time.sleep(.08)
    finally:
        tmp.unlink(missing_ok=True)

def limit():
    try:
        return max(1,min(6,int(read(CONFIG,2))))
    except (OSError, ValueError, TypeError):
        return 2

def plan(questions, records, force=''):
    qmap={q['id']:q for q in questions}
    if force and force not in qmap: raise ValueError('未知题号')
    done={k for k,r in records.items() if k in qmap and same_question(r,qmap[k]) and accepted_review(r)}
    pending=[k for k in qmap if k not in done] if not force else [force]
    pending.sort(key=lambda k:k in records)
    deps={k:resolve_dep_chain(k,qmap) for k in pending}
    return pending,deps

def main(args):
    def arg(name,default=''):
        return args[args.index(name)+1] if name in args else default
    run=ROOT/arg('--resume-dir')
    res=run/'results.json'
    progress=run/'active_questions.json'
    force=arg('--qid')
    questions=read(ROOT/arg('--src'),[])
    records={r['id']:r for r in read(res,[])}
    pending,deps=plan(questions,records,force)
    if force:
        args=args.copy()
        i=args.index('--qid')
        del args[i:i+2]
    active={}
    batch=run/'tasks'/uuid.uuid4().hex[:10]
    batch.mkdir(parents=True)
    errors=[]
    def publish():
        save(progress,dict(pid=os.getpid(),time=time.time(),active={k:v[2] for k,v in active.items()},
             waiting=[k for k in pending if any(d in active or d in pending for d in deps[k])]))
    def launch(k):
        folder=batch/('q'+str(next(i for i,q in enumerate(questions) if q['id']==k)))
        folder.mkdir()
        if (run/'work/ext').exists():
            shutil.copytree(run/'work/ext',folder/'work/ext')
        save(folder/'results.json',[records[d] for d in deps[k] if d in records])
        cmd=args.copy()
        cmd[cmd.index('--resume-dir')+1]=str(folder)
        cmd+=['--qid',k,'--no-deps','--no-pre-extract']
        proc=subprocess.Popen([sys.executable,'-u','offline_agent/agent.py',*cmd],cwd=ROOT)
        active[k]=(proc,folder,time.time())
        print(f'[调度] 开始 {k}，并发 {len(active)}/{limit()}',flush=True)
        publish()
    def collect(k):
        proc,folder,_=active[k]
        item=next((r for r in read(folder/'results.json',[]) if r['id']==k),None)
        if proc.returncode or not item:
            errors.append(k)
            print(f'[调度] {k} 子任务失败，保留原记录，退出码 {proc.returncode}',flush=True)
            return
        trace=folder/('trace_'+k+'.md')
        if trace.exists(): shutil.copyfile(trace,run/trace.name)
        with results_lock(run):
            latest={r['id']:r for r in read(res,[])}
            if latest.get(k)==records.get(k):
                latest[k]=item
                save(res,sorted(latest.values(),key=lambda r:r.get('index',9999)))
        records.update(latest)
        print(f'[调度] 已保存 {k}',flush=True)
    try:
        while active or pending:
            for k,(proc,folder,started) in list(active.items()):
                if proc.poll() is not None:
                    collect(k)
                    del active[k]
            while pending and len(active)<limit():
                k=next((k for k in pending if not any(d in pending or d in active for d in deps[k])),None)
                if k is None:
                    if not active: raise ValueError('题目依赖形成循环')
                    break
                pending.remove(k)
                launch(k)
            publish()
            if active: time.sleep(1)
    finally:
        for proc,_,_ in active.values():
            if proc.poll() is None: proc.terminate()
        progress.unlink(missing_ok=True)
    print('[调度] 队列结束，异常题号', errors,flush=True)
    if errors: sys.exit(1)

if __name__=='__main__': main(sys.argv[1:])

