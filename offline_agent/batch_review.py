"""Review saved answers only. No solving or evidence extraction."""
import time, uuid, threading, queue

from agent import run_auto_review
from server_queue import results_lock, read, save
from review import accepted_review, review_input_id, REVIEW_REVISION, same_question


def key(row):
    return REVIEW_REVISION + ':' + review_input_id(row)


def eligible(row, force=False):
    if row.get("status") not in ("已完成", "待复核") or accepted_review(row):
        return False
    if not str(row.get("answer") or "").strip() or row.get("local_credential") or str(row["answer"]).startswith("LOCAL_VOLUME_CREDENTIAL_"):
        return False
    if max(row.get("wb_until",0),row.get("batch_until",0)) > time.time():
        return False
    if not force and row.get("batch_checked") == key(row):
        return False
    return True


def review_saved(folder, original, api, force=False):
    path = folder / 'results.json'
    token = uuid.uuid4().hex
    with results_lock(folder):
        rows = read(path, [])
        old = next((x for x in rows if x['id']==original['id']), None)
        if old != original or not eligible(old,force):
            return '已跳过'
        current = dict(old, status='待复核', batch_until=time.time()+420, batch_job=token,
                       review={'verdict':'正在复核','reason':'正在独立复核已保存的答案与证据'})
        current.pop('wb_until',None)
        rows[rows.index(old)] = current
        save(path,rows)
    print('[补复核]',old['id'],flush=True)
    try:
        for attempt, timeout in enumerate((120,240)):
            result = dict(old,status='已完成')
            result.pop('review',None)
            trace = folder / f'batch_review_{token}_{attempt}.md'
            result = run_auto_review(result,trace,api,'local','fast','high',request_timeout=timeout)
            verdict = result['review']
            why = str(verdict.get('reason','')).lower()
            if verdict.get('verdict')!='调用失败' or not any(k in why for k in ('timed out','timeout','超时')):
                break
            if not attempt:
                print('[超时重试]',old['id'],flush=True)
        if verdict.get('verdict') in ('通过','改判') and result['status']=='已完成':
            verdict.update(revision=REVIEW_REVISION,input_id=review_input_id(result))
        if not accepted_review(result):
            result['status']='待复核'
    except Exception as exc:
        result = dict(old,status='待复核',review={'verdict':'调用失败','reason':str(exc)[:300]})
    for field in ('batch_until','batch_job','wb_until'):
        result.pop(field,None)
    result['batch_checked']=key(result)
    with results_lock(folder):
        rows=read(path,[])
        if current not in rows:
            return '记录已更新，已跳过'
        rows[rows.index(current)]=result
        save(path,rows)
    print(old['id'],result['status'],result['review'].get('verdict'),flush=True)
    return result['status']



class ReviewQueue:
    def __init__(self,panel):
        self.panel=panel
        self.jobs=queue.Queue()
        self.lock=threading.Lock()
        self.pending=set()
        self.active=''
        self.message='自动补复核已开启'

    def status(self):
        with self.lock:
            return dict(total=len(self.pending),active=self.active,message=self.message)

    def scan(self,force=False):
        panel=self.panel
        st=panel.get_active_match()
        running=panel.get_running_map()
        count=0
        for mode,cfg in st.get('tracks',{}).items():
            folder=panel.ROOT/cfg['resume_dir']
            records=read(folder/'results.json',[])
            if not records:
                continue
            questions=read(panel.ROOT/cfg['src'],[])
            paths=panel.source_paths(questions,cfg.get('abs_paths') or ()) if mode=='comp' else []
            src={q['id']:dict(q,abs_paths=q.get('abs_paths') or paths) for q in questions}
            for row in records:
                qid=row['id']
                if qid not in src or not same_question(row,src[qid]) or not eligible(row,force):
                    continue
                if mode in running and not force:
                    continue
                item=(str(folder),qid)
                with self.lock:
                    if item in self.pending:
                        continue
                    self.pending.add(item)
                    self.jobs.put((item,st['tag'],mode,folder,row,force))
                    count+=1
        return count

    def work(self):
        while True:
            item,tag,mode,folder,row,force=self.jobs.get()
            try:
                st=self.panel.get_active_match()
                cfg=st.get('tracks',{}).get(mode)
                if st['tag']!=tag or not cfg or self.panel.ROOT/cfg['resume_dir']!=folder:
                    continue
                if mode in self.panel.get_running_map():
                    self.jobs.put((item,tag,mode,folder,row,force))
                    self.jobs.task_done()
                    time.sleep(2)
                    item=None
                    continue
                with self.lock:
                    self.active=row['id']
                result=review_saved(folder,row,self.panel.get_llm_api_base(),force)
                self.message=f"{row['id']} {result}"
            except Exception as exc:
                self.message=f"补复核异常 {str(exc)[:120]}"
                print(self.message,flush=True)
            finally:
                if item is not None:
                    with self.lock:
                        self.pending.discard(item)
                        self.active=''
                    self.jobs.task_done()

    def watch(self):
        while True:
            try:
                self.scan()
            except Exception as exc:
                self.message=f"扫描异常 {str(exc)[:120]}"
            time.sleep(10)

    def start(self):
        for target in (self.work,self.watch):
            threading.Thread(target=target,daemon=True).start()
