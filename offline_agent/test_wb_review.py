from pathlib import Path
import sys,json,threading,tempfile,time,urllib.request,subprocess
from unittest.mock import patch
import panel,review,server_queue,wb_guide
from agent import save_question_result
def test_workbuddy():
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)
        src=folder/'src.json'
        qs=[dict(index=i,id='Q'+str(i),question='test',question_full='test',options='') for i in range(1,7)]
        server_queue.save(src,qs)
        cfg=dict(src=str(src),material='test',resume_dir=str(folder),log=str(folder/'log'))
        state=dict(tag='test',tracks={'mobile':cfg})
        api=panel._SingleBindHTTPServer(('127.0.0.1',0),panel.Handler)
        port=api.server_port
        threading.Thread(target=api.serve_forever,daemon=True).start()
        def post(i,**kw):
            data=dict(tag='test',mode='mobile',qid='Q'+str(i),run=str(folder),answer='A',evidence='file:1',raw_evidence='test data')
            data.update(kw)
            req=urllib.request.Request(f'http://127.0.0.1:{port}/api/wb_submit',json.dumps(data).encode(),{'Content-Type':'application/json'})
            return json.load(urllib.request.urlopen(req))['ok']
        gate=threading.Event()
        workers=set()
        def audit(*args,**kwargs):
            workers.add(threading.current_thread())
            gate.wait(4)
            i=args[3]['id']
            if i=='Q3': raise TimeoutError('timed out')
            if i=='Q5' and kwargs['request_timeout']==60: raise TimeoutError('timed out')
            return dict(verdict='证据不足' if i=='Q2' else '通过',reason='test')
        def rows():
            return panel.get_tracks_summary()[1]
        with patch.object(panel,'PORT',port), patch.object(panel,'get_active_match',return_value=state), patch.object(review,'audit_one',side_effect=audit):
            old=wb_guide.preview(panel.ROOT,state,"mobile","Q1")
            ext=folder/"work/ext"
            ext.mkdir()
            (ext/"MOBILE_SUMMARY.txt").write_text("new summary",encoding="utf8")
            updated=wb_guide.preview(panel.ROOT,state,"mobile","Q1")
            assert "new summary" in updated and updated != old
            assert not post(1,tag='wrong') and not post(1,raw_evidence='')
            assert all(post(i) for i in range(1,6))
            assert not post(1) and rows()[0]['status']=='正在复核'
            assert not save_question_result(folder,dict(qs[0],answer='B',status='待复核'))
            assert panel.manual_update_answer('mobile','Q4','C','manual')[0]
            gate.set()
            for _ in range(80):
                if all(x['status']!='正在复核' for x in rows()): break
                time.sleep(.05)
            for worker in workers:
                worker.join(12)
                assert not worker.is_alive()
            r=rows()
            print([(x['id'],x['status'],x['verdict']) for x in r])
            assert r[0]['status']=='已完成' and r[0]['verdict']=='通过'
            assert r[1]['status']==r[2]['status']=='待复核'
            assert r[3]['answer']=='C' and r[4]['status']=='已完成'
            assert not post(1)
            assert server_queue.read(folder/'results.json',[])[1]['answer']=='A'
        api.shutdown()
        api.server_close()
if __name__=='__main__':
    test_workbuddy()
