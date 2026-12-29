"""Isolated tests for saved-answer review and the bulk endpoint."""
from pathlib import Path
import tempfile, threading, json, urllib.request, time
from unittest.mock import patch
import panel, batch_review, review
from server_queue import save,read

def test_batch():
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)
        path=folder/'results.json'
        src=folder/'questions.json'
        cfg=dict(src=str(src),material='test',resume_dir=str(folder),log=str(folder/'log'))
        state=dict(tag='test',tracks={'mobile':cfg})
        rows=[dict(index=i,id=f'q{i}',question='x',question_full='x',options='',answer='A',raw_evidence='text',evidence='file',status='待复核') for i in range(6)]
        save(src,rows)
        rows[2]['answer']=''
        rows[3].update(status='已完成',review=dict(verdict='通过',source='manual'))
        rows[4].update(status='已完成',review=dict(verdict='通过'))
        rows[5].update(status='未完成')
        save(path,rows)
        attempts=[]
        def audit(*args,**kw):
            qid=args[3]['id']
            attempts.append((qid,kw['request_timeout']))
            if qid=='q0' and kw['request_timeout']==120: raise TimeoutError('timed out')
            return dict(verdict='证据不足' if qid=='q1' else '通过',reason='test')
        api=panel._SingleBindHTTPServer(('127.0.0.1',0),panel.Handler)
        threading.Thread(target=api.serve_forever,daemon=True).start()
        q=batch_review.ReviewQueue(panel)
        def post():
            req=urllib.request.Request(f'http://127.0.0.1:{api.server_port}/api/review_pending',b'{"tag":"test"}',{'Content-Type':'application/json'})
            return json.load(urllib.request.urlopen(req))
        with patch.object(panel,'REVIEW_QUEUE',q),patch.object(panel,'get_active_match',return_value=state),patch.object(panel,'get_running_map',return_value={}),patch.object(review,'audit_one',side_effect=audit):
            assert q.scan()==3 and q.scan()==0
            assert '新增 0' in post()['msg']
            threading.Thread(target=q.work,daemon=True).start()
            q.jobs.join()
            assert q.scan()==0
            assert attempts==[('q0',120),('q0',240),('q1',120),('q4',120)]
            assert '新增 1' in post()['msg']
            q.jobs.join()
            tracks,shown=panel.get_tracks_summary()
            assert tracks['mobile']['done']==3 and tracks['mobile']['review']==2
            assert shown[1]['status']=='待复核'
            recs=read(path,[])
            recs[1]['raw_evidence']='updated'
            save(path,recs)
            assert q.scan()==1
            q.jobs.join()
            print('PASS queue, deduplication, HTTP, timeout retry, historical inputs, green validation, rescan')
        api.shutdown()
        api.server_close()
if __name__=='__main__':
    test_batch()
