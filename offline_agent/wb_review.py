"""WorkBuddy submissions use the same independent reviewer as the panel."""
import json
import sys
import time
import uuid
from pathlib import Path

from agent import run_auto_review, _build_server_entity_context
from review import REVIEW_REVISION, accepted_review, review_input_id, same_question
from server_queue import read, save, results_lock


def locate(panel, body):
    state = panel.get_active_match()
    mode = body["mode"]
    cfg = state["tracks"][mode]
    if body["tag"] != state["tag"] or body["run"] != cfg["resume_dir"]:
        raise ValueError("场次已变更，请重新复制 WB 提示词")
    questions = read(panel.ROOT / cfg["src"], [])
    q = next((x for x in questions if x["id"] == body["qid"]), None)
    if not q:
        raise ValueError("题库无此题")
    paths = q.get("abs_paths") or (panel.source_paths(questions, cfg.get("abs_paths") or ()) if mode == "comp" else [])
    record = {k: q.get(k, "") for k in ("index", "id", "material", "material_name", "event",
                                        "question", "question_full", "options", "previous")}
    record.update(abs_paths=paths)
    return panel.ROOT / cfg["resume_dir"], record


def prepare(panel, body):
    folder, rec = locate(panel, body)
    state=panel.get_active_match()
    if state["tag"]!=body["tag"] or state["tracks"][body["mode"]]["resume_dir"]!=body["run"]:
        raise ValueError("场次已变更，请重新复制提示词")
    for key in ("answer", "evidence", "raw_evidence", "alternatives_seen", "steps"):
        value = body.get(key, "")
        if not isinstance(value, str) or len(value) > 50000:
            raise ValueError("字段格式错误 " + key)
        rec[key] = value.strip()
        if not rec[key] and key in ("answer", "evidence", "raw_evidence"):
            raise ValueError("缺少 " + key)
    if rec["answer"].lower() in {"none", "null", "n/a", "待复核", "未完成", "已完成"}:
        raise ValueError("请提交明确答案")
    path = folder / "results.json"
    now = time.time()
    rec.update(status="待复核", wb_job=uuid.uuid4().hex, wb_until=now+300, wb_start=now,
               draft_answer=rec["answer"], draft_status="已完成", tools="WorkBuddy",
               review={"verdict":"正在复核", "reason":"WorkBuddy 已提交，正在独立复核"})
    with results_lock(folder):
        rows = {x["id"]:x for x in read(path, [])}
        old = rows.get(rec["id"])
        if old:
            if not same_question(old, rec):
                raise ValueError("同题号的检材或题目有变更，已保留原记录")
            if accepted_review(old) or old.get("wb_until", 0) > now:
                raise ValueError("本题已通过或正在复核，无需重复提交")
            if old.get("entity_context"):
                rec["entity_context"] = old["entity_context"]
        rows[rec["id"]] = rec
        save(path, sorted(rows.values(), key=lambda x:x.get("index",9999)))
    return folder, rec, body["mode"], panel.get_llm_api_base()


def finish(folder, draft, mode, api):
    rec = dict(draft, status="已完成")
    trace = folder / ("wb_review_" + draft["wb_job"] + ".md")
    try:
        if mode == "server":
            rec["entity_context"] = _build_server_entity_context(folder, rec)
        elif mode == "prog":
            from program_inventory import inventory, describe_question
            rec["entity_context"] = describe_question(rec["question_full"], *inventory(rec["abs_paths"]))
        # Each attempt starts from the same evidence, without the prior review transcript.
        initial = rec.copy()
        rec = run_auto_review(rec, trace, api, "local", "fast", "high", request_timeout=60)
        if rec["review"].get("verdict") == "调用失败" and "timed out" in str(rec["review"].get("reason")).lower():
            trace = trace.with_name(trace.stem + "_retry.md")
            rec = run_auto_review(initial, trace, api, "local", "fast", "high", request_timeout=180)
        review = rec["review"]
        if review.get("verdict") in ("通过", "改判") and rec["status"] == "已完成":
            review.update(revision=REVIEW_REVISION, input_id=review_input_id(rec))
        if not accepted_review(rec):
            rec["status"] = "待复核"
    except Exception as exc:
        rec = dict(draft, review={"verdict":"调用失败", "reason":str(exc)[:300]})
    rec.pop("wb_until", None)
    rec["elapsed_min"] = round((time.time()-draft["wb_start"])/60, 2)
    path = folder / "results.json"
    with results_lock(folder):
        rows = read(path, [])
        for i, row in enumerate(rows):
            if row["id"] == draft["id"] and row == draft:
                rows[i] = rec
                save(path, rows)
                return rec["status"], rec["review"]["verdict"]
    return "已跳过", "复核期间记录已变更"


if __name__ == "__main__":
    import panel
    body = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8-sig"))
    print(*finish(*prepare(panel, body)))
