#!/usr/bin/env python3
"""
实时监控流量检材（net）与服务器检材（server）刷题进度。

功能：
1. 自动从 offline_agent/logs/panel_state.json 定位最新的 net / server 检材任务（也可通过参数指定 tag 或路径）。
2. 实时监控两路检材的 results.json、日志（*.log）与 trace_<QID>.md。
3. 每处理完一题（新增记录或状态/答案/终审发生变化）立即输出结构化解题汇报。
4. 若题目未解出（未完成 / 空答案）或未通过终审（待复核 / 证据不足 / 终审异常），自动解析 results.json 与 trace_<QID>.md 分析失败原因并给出排查建议。
5. 同步写入 JSONL 事件流（monitor_events.jsonl）与可读报告日志（monitor_report.log）。
6. 支持 --wait-next：等待下一道新处理完的题，输出完整汇报后退出（便于自动化/对话代理逐题唤醒汇报）。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

# Windows 控制台强制 UTF-8 输出，防止中文/符号乱码
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = Path(__file__).resolve().parent.parent
STATE_FILE = ROOT / "offline_agent" / "logs" / "panel_state.json"
DEFAULT_EVENTS_FILE = ROOT / "offline_agent" / "logs" / "monitor_events.jsonl"
DEFAULT_REPORT_FILE = ROOT / "offline_agent" / "logs" / "monitor_report.log"
PANEL_STATUS_URL = "http://127.0.0.1:8788/api/status"

MODE_NAMES = {
    "net": "流量检材 [net]",
    "server": "服务器检材 [server]",
    "mobile": "手机检材 [mobile]",
    "comp": "计算机检材 [comp]",
    "prog": "程序分析 [prog]",
}

NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


@dataclass
class Track:
    mode: str
    tag: str
    material: str
    src_path: Path
    run_dir: Path
    log_path: Path
    results_path: Path
    total_questions: int = 0
    question_map: dict[str, dict[str, Any]] = field(default_factory=dict)
    # 已见记录签名：{qid: signature}
    seen_sigs: dict[str, str] = field(default_factory=dict)
    # 日志读取偏移
    log_offset: int = 0
    current_qid: str = ""
    current_step: str = ""
    last_log_line: str = ""
    done_banner_seen: bool = False
    is_running: bool = False

    def label(self) -> str:
        return f"{MODE_NAMES.get(self.mode, self.mode)} ({self.tag})"


def _resolve_path(raw: str) -> Path:
    p = Path(raw).expanduser()
    return p if p.is_absolute() else (ROOT / p)


def _read_json_safe(path: Path) -> Any:
    if not path.exists():
        return None
    for _ in range(3):
        try:
            text = path.read_text(encoding="utf-8")
            if not text.strip():
                return None
            return json.loads(text)
        except Exception:
            time.sleep(0.1)
    return None


def _load_track_questions(track: Track) -> None:
    data = _read_json_safe(track.src_path)
    if isinstance(data, list):
        track.total_questions = len(data)
        track.question_map = {str(q.get("id")): q for q in data if q.get("id")}


def _rec_signature(rec: dict[str, Any]) -> str:
    rev = rec.get("review") or {}
    payload = {
        "status": rec.get("status", ""),
        "answer": rec.get("answer", ""),
        "draft_answer": rec.get("draft_answer", ""),
        "verdict": rev.get("verdict", ""),
        "rev_reason": rev.get("reason", ""),
        "reason": rec.get("reason", ""),
        "finished_at": rec.get("finished_at", ""),
        "elapsed_min": rec.get("elapsed_min", 0),
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def discover_tracks(
    modes: list[str],
    tag_overrides: dict[str, str],
) -> list[Track]:
    state = _read_json_safe(STATE_FILE) or {}
    matches: dict[str, dict[str, Any]] = state.get("matches") or {}

    found: list[Track] = []
    for mode in modes:
        candidates: list[tuple[float, str, dict[str, Any]]] = []
        forced_tag = tag_overrides.get(mode, "").strip()
        for tag, mdata in matches.items():
            if forced_tag and tag != forced_tag:
                continue
            cfg = (mdata.get("tracks") or {}).get(mode)
            if not cfg:
                continue
            # 评分：优先选取存在且最新修改过的 run_dir / log / src
            mtime = 0.0
            for key in ("resume_dir", "log", "src"):
                val = cfg.get(key)
                if not val:
                    continue
                p = _resolve_path(val)
                if p.exists():
                    mtime = max(mtime, p.stat().st_mtime)
                    rp = p / "results.json" if key == "resume_dir" else None
                    if rp and rp.exists():
                        mtime = max(mtime, rp.stat().st_mtime)
            candidates.append((mtime, tag, cfg))

        if not candidates:
            continue
        candidates.sort(key=lambda x: x[0], reverse=True)
        _, tag, cfg = candidates[0]
        run_dir = _resolve_path(cfg["resume_dir"])
        track = Track(
            mode=mode,
            tag=tag,
            material=str(cfg.get("material", tag)),
            src_path=_resolve_path(cfg["src"]),
            run_dir=run_dir,
            log_path=_resolve_path(cfg["log"]),
            results_path=run_dir / "results.json",
        )
        _load_track_questions(track)
        if track.log_path.exists():
            # 初始化时从末尾开始实时跟踪新日志，但先提取当前正在跑的题号/步数
            _init_log_state(track)
        found.append(track)
    return found


def _init_log_state(track: Track) -> None:
    try:
        content = track.log_path.read_text(encoding="utf-8", errors="replace")
        track.log_offset = len(content.encode("utf-8"))
        lines = [ln.strip() for ln in content.splitlines() if ln.strip()]
        if lines:
            track.last_log_line = lines[-1]
        for ln in reversed(lines[-80:]):
            if "[DONE] 全部完成" in ln:
                track.done_banner_seen = True
                break
            m_step = re.search(r"\[Step\s+(\d+)\]\s+tools=(.+)", ln)
            if m_step and not track.current_step:
                track.current_step = f"Step {m_step.group(1)} {m_step.group(2)}"
            m_start = re.search(r"\[\*\]\s+开始\s+([A-Za-z0-9_-]+)", ln)
            if m_start:
                track.current_qid = m_start.group(1)
                break
            m_done = re.search(r"\[\+\]\s+([A-Za-z0-9_-]+)\s+->", ln)
            if m_done:
                track.current_qid = f"{m_done.group(1)}（刚完成）"
                break
    except Exception:
        pass


def fetch_panel_env() -> dict[str, Any]:
    try:
        with NO_PROXY.open(PANEL_STATUS_URL, timeout=1.5) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return {}


def detect_running_modes(tracks: list[Track], panel_status: dict[str, Any]) -> dict[str, str]:
    """检测每路检材是否真正在跑 agent.py（不仅看 panel_state，也直接检查进程命令行）。"""
    running: dict[str, str] = {}
    pmap = panel_status.get("running_map") or {}
    for t in tracks:
        if t.mode in pmap and pmap[t.mode]:
            running[t.mode] = str(pmap[t.mode])

    if os.name == "nt":
        ps_cmd = (
            "Get-CimInstance Win32_Process | "
            "Where-Object { $_.Name -match 'python' -and $_.CommandLine -match 'agent\\.py' } | "
            "Select-Object ProcessId, CommandLine | ConvertTo-Json -Compress"
        )
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                check=False,
            )
            raw = (r.stdout or "").strip()
            if raw:
                procs = json.loads(raw)
                if isinstance(procs, dict):
                    procs = [procs]
                for p in procs:
                    cmdline = str(p.get("CommandLine") or "")
                    pid = p.get("ProcessId")
                    for t in tracks:
                        if t.mode in running:
                            continue
                        mode_hit = bool(re.search(rf"--mode\s+{re.escape(t.mode)}\b", cmdline))
                        dir_hit = t.run_dir.name in cmdline or t.material in cmdline
                        if dir_hit or mode_hit:
                            running[t.mode] = f"PID {pid} (agent.py)"
        except Exception:
            pass
    else:
        try:
            r = subprocess.run(
                ["ps", "-eo", "pid,args"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                check=False,
            )
            for ln in (r.stdout or "").splitlines():
                if "agent.py" not in ln:
                    continue
                for t in tracks:
                    if t.mode in running:
                        continue
                    if t.run_dir.name in ln or re.search(rf"--mode\s+{re.escape(t.mode)}\b", ln):
                        pid = ln.strip().split(None, 1)[0]
                        running[t.mode] = f"PID {pid} (agent.py)"
        except Exception:
            pass

    for t in tracks:
        t.is_running = t.mode in running
    return running


def classify_result(rec: dict[str, Any]) -> tuple[str, str]:
    """返回 (category, display_label)，category in {'solved', 'review', 'failed'}。"""
    status = str(rec.get("status") or "").strip()
    answer = str(rec.get("answer") or "").strip()
    rev = rec.get("review") or {}
    verdict = str(rev.get("verdict") or "").strip()

    if status == "已完成" and answer and verdict in ("通过", "改判"):
        return "solved", f"✅ 已解出（终审:{verdict}）"
    if status == "已完成" and answer and verdict in ("", "-"):
        return "solved", "✅ 已完成（未开终审）"
    if status == "待复核" or verdict == "证据不足":
        return "review", f"⚠️ 待复核（终审:{verdict or '无'}）"
    if status == "已完成" and answer and verdict not in ("通过", "改判"):
        return "review", f"⚠️ 答案已出但终审异常（{verdict}）"
    return "failed", f"❌ 未解出（状态:{status or '未知'}{' / 终审:' + verdict if verdict else ''}）"


def analyze_failure(track: Track, rec: dict[str, Any]) -> dict[str, Any]:
    """综合 results.json 与 trace_<QID>.md 分析未解出/待复核原因。"""
    qid = str(rec.get("id") or "")
    trace_path = track.run_dir / f"trace_{qid}.md"
    trace_text = ""
    if trace_path.exists():
        try:
            trace_text = trace_path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            trace_text = ""

    status = str(rec.get("status") or "").strip()
    answer = str(rec.get("answer") or "").strip()
    reason = str(rec.get("reason") or "").strip()
    rev = rec.get("review") or {}
    verdict = str(rev.get("verdict") or "").strip()
    rev_reason = str(rev.get("reason") or "").strip()
    raw_ev = str(rec.get("raw_evidence") or "").strip()
    alts = str(rec.get("alternatives_seen") or "").strip()
    elapsed_min = rec.get("elapsed_min", 0)

    tags: list[str] = []
    details: list[str] = []
    suggestions: list[str] = []

    # 1. trace 级统计与故障特征
    step_nums = [int(x) for x in re.findall(r"^### Step (\d+)\b", trace_text, re.M)]
    max_step = max(step_nums) if step_nums else 0
    shell_count = len(re.findall(r"^### Step \d+ `run_shell`", trace_text, re.M))
    forced_submit = "### Final 强制提交" in trace_text
    repeat_blocked = len(re.findall(r"\[系统(?:拦截-禁止复读|强制中断复读)\]", trace_text))
    same_fail_3 = "[系统警告] 同一命令已连续失败 3 次" in trace_text
    empty_streak_4 = trace_text.count("[系统破局提醒]")
    submit_intercepts = len(re.findall(r"^### Step \d+ 提交校验拦截", trace_text, re.M))

    m_to = re.search(r"> 触发单题超时（([^）]+)）", trace_text)
    if m_to or ("超时" in reason and "达到步数上限" not in reason):
        tags.append("单题超时未收敛")
        details.append(f"触发单题超时（{m_to.group(1) if m_to else f'{elapsed_min} min'}），探案过程耗时过长未能正常提交。")
        suggestions.append("改用 8m 深挖或拆小检索范围，先读 work/ext/ 预提取摘要再用 Python 精查。")

    if (not m_to) and ("达到步数上限" in reason or forced_submit):
        tags.append("达到步数上限")
        details.append(f"共执行到 Step {max_step}（run_shell={shell_count} 次），触及步数上限。")
        suggestions.append("排查是否存在无效循环或大范围扫描，必要时人工提示目标文件/协议/表名后单题救急重跑。")

    m_llm = re.search(r"> LLM 接口调用失败：(.+)", trace_text)
    if m_llm:
        tags.append("LLM接口异常")
        details.append(f"LLM 调用中断：{m_llm.group(1)[:220]}")
        suggestions.append("检查 SSH 隧道及 http://127.0.0.1:8080/health 并发槽位与远端服务状态。")

    m_final_err = re.search(r"> 末轮强制提交失败：(.+)", trace_text)
    if m_final_err:
        tags.append("末轮强制提交失败")
        details.append(f"强制结算阶段异常：{m_final_err.group(1)[:220]}")

    if "XML 残余标签" in reason:
        tags.append("输出格式损坏(XML残余)")
        details.append("模型工具调用参数混入 </parameter> 等 XML 残余标签，被系统拦截清空。")

    if submit_intercepts:
        tags.append("提交校验拦截")
        details.append(f"初审答案曾触发 {submit_intercepts} 次系统校验拦截（空值/占位符/哈希长度不符）。")

    if forced_submit and not answer:
        tags.append("强制结算无证据")
        details.append("进入强制结算后模型仍无法提供确凿证据，主动留空未交。")

    if repeat_blocked >= 2:
        tags.append("陷入命令复读循环")
        details.append(f"重复执行相同命令被系统拦截 {repeat_blocked} 次，说明检索策略卡住。")

    if same_fail_3:
        tags.append("同一命令连续报错")
        details.append("存在同一命令连续失败 3 次以上的记录。")

    if empty_streak_4:
        tags.append("连续无有效输出")
        details.append(f"出现 {empty_streak_4} 次「连续 4 条命令无输出或报错」告警，可能找错路径/筛选条件。")

    # 2. 扫描 trace 中的关键命令报错（提取出现最多的几类）
    err_patterns = [
        ("环境/命令缺失", r"(?:command not found|not recognized as an internal or external command|不是内部或外部命令|No module named [^\s'\"]+|ModuleNotFoundError: [^\n]+|FileNotFoundError: [^\n]+)"),
        ("命令超时", r"命令超时（>[^）]+）"),
        ("权限/路径错误", r"(?:PermissionError|Access is denied|拒绝访问|No such file or directory|cannot find the path|找不到指定的路径|路径不存在|\[系统拦截\](?!-禁止复读)|安全拦截|禁止访问)"),
        ("工具/解析报错", r"(?:Traceback \(most recent call last\)|SyntaxError: [^\n]+|UnicodeDecodeError: [^\n]+|OperationalError: [^\n]+|tshark: [^\n]+|ewfmount[^\n]*(?:error|fail)|JSONDecodeError: [^\n]+)"),
    ]
    matched_err_lines: list[str] = []
    for err_label, pat in err_patterns:
        hits = re.findall(pat, trace_text, re.I)
        if hits:
            if err_label not in tags:
                tags.append(err_label)
            uniq = Counter(h.strip()[:120] for h in hits).most_common(2)
            for snippet, cnt in uniq:
                matched_err_lines.append(f"[{err_label}×{cnt}] {snippet}")

    # 3. 终审打回/异常分析
    if verdict == "证据不足":
        tags.append("终审打回-证据不足")
        details.append(f"初审给出 {rec.get('draft_answer', answer)!r}，但独立终审打回：{rev_reason or '未附详细理由'}")
        if re.search(r"诱饵|限定|old|test|next|历史", rev_reason, re.I):
            tags.append("疑似诱饵/限定词陷阱")
        if re.search(r"计数|行号|去重|心算|聚合", rev_reason):
            tags.append("计数口径/证据不完整")
        if re.search(r"格式|精度|单位|毫秒|大小写|长度", rev_reason):
            tags.append("答案格式/精度问题")
        if re.search(r"主体|人物|对象|层级|包名|组件", rev_reason):
            tags.append("主体/层级不匹配")
        suggestions.append("重点核对终审指出的证据缺口，补查对应原始文件/日志/命令完整输出后再确认。")
    elif verdict in ("调用失败", "解析失败"):
        tags.append(f"终审{verdict}")
        details.append(f"终审裁判返回异常（{verdict}）：{rev_reason[:220]}")
        suggestions.append("可人工核验 raw_evidence，或单独重跑终审确认。")

    # 4. 通用兜底说明
    if not answer and not tags:
        tags.append("未找到直接证据")
    if reason and (not rev_reason or reason not in rev_reason):
        clean_rsn = re.sub(r"\s+", " ", reason).strip()
        if clean_rsn and not any(clean_rsn[:40] in d for d in details):
            details.append(f"模型阻塞原因：{clean_rsn[:320]}")

    if not suggestions:
        if track.mode == "net":
            suggestions.append("建议核查 lxb.pcapng 对应协议流/HTTP 对象/DNS/TLS 或用 tshark 导出指定帧区间手工确认。")
        elif track.mode == "server":
            suggestions.append("建议核查 work/ext/ 下已提取目录或直接检查 E01 对应分区/虚拟机磁盘/容器/数据库/日志。")
        else:
            suggestions.append("建议读取对应 trace 文件定位最后有效的线索，再做单题针对性攻坚。")

    return {
        "trace_path": str(trace_path) if trace_path.exists() else "",
        "max_step": max_step,
        "shell_count": shell_count,
        "forced_submit": forced_submit,
        "tags": list(dict.fromkeys(tags)),
        "details": details,
        "error_samples": matched_err_lines[:6],
        "suggestions": list(dict.fromkeys(suggestions)),
        "has_raw_evidence": bool(raw_ev),
        "alternatives_preview": re.sub(r"\s+", " ", alts)[:180] if alts else "",
    }


def get_track_stats(track: Track) -> dict[str, int]:
    recs = _read_json_safe(track.results_path)
    if not isinstance(recs, list):
        recs = []
    solved = review = failed = 0
    seen_ids = set()
    for r in recs:
        qid = str(r.get("id") or "")
        if not qid:
            continue
        seen_ids.add(qid)
        cat, _ = classify_result(r)
        if cat == "solved":
            solved += 1
        elif cat == "review":
            review += 1
        else:
            failed += 1
    total = max(track.total_questions, len(seen_ids))
    pending = max(0, total - len(seen_ids))
    return {
        "total": total,
        "processed": len(seen_ids),
        "solved": solved,
        "review": review,
        "failed": failed,
        "pending": pending,
    }


def format_report(track: Track, rec: dict[str, Any], is_update: bool) -> tuple[str, dict[str, Any]]:
    qid = str(rec.get("id") or "UNKNOWN")
    question = str(rec.get("question") or track.question_map.get(qid, {}).get("question", "")).strip()
    cat, badge = classify_result(rec)
    answer = str(rec.get("answer") or "").strip()
    draft_ans = str(rec.get("draft_answer") or "").strip()
    elapsed = rec.get("elapsed_min", 0)
    finished = str(rec.get("finished_at") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    rev = rec.get("review") or {}
    verdict = str(rev.get("verdict") or "-")
    rev_s = rev.get("elapsed_s", 0)
    rev_reason = str(rev.get("reason") or "").strip()
    ev = re.sub(r"\s+", " ", str(rec.get("evidence") or "")).strip()
    stats = get_track_stats(track)

    action_word = "更新/重跑完成" if is_update else "处理完成"
    lines = [
        "=" * 76,
        f"[{finished}] {track.label()} · {qid} {action_word}",
        f"状态：{badge} ｜ 耗时：{elapsed} min ｜ 终审：{verdict} ({rev_s}s)",
        f"题目：{question}",
    ]
    if answer:
        lines.append(f"答案：{answer}")
        if draft_ans and draft_ans != answer:
            lines.append(f"初审答案：{draft_ans}（终审改判/调整）")
    else:
        lines.append("答案：（空）")
    if ev:
        lines.append(f"依据：{ev[:260]}{'...' if len(ev) > 260 else ''}")
    if rev_reason and cat == "solved":
        lines.append(f"终审说明：{rev_reason[:220]}")

    analysis: dict[str, Any] = {}
    if cat != "solved":
        analysis = analyze_failure(track, rec)
        lines.append("-" * 76)
        lines.append(f"原因分析标签：{' / '.join(analysis['tags']) or '待人工核查'}")
        if analysis["max_step"]:
            lines.append(
                f"执行轨迹：共 {analysis['max_step']} 步（run_shell {analysis['shell_count']} 次"
                f"{'，触发强制结算' if analysis['forced_submit'] else ''}）"
            )
        for d in analysis["details"]:
            lines.append(f"  - {d}")
        if analysis["error_samples"]:
            lines.append("  关键报错摘录：")
            for s in analysis["error_samples"]:
                lines.append(f"    * {s}")
        if analysis["alternatives_preview"]:
            lines.append(f"  已见候选/排除：{analysis['alternatives_preview']}")
        lines.append("  建议下一步：")
        for s in analysis["suggestions"]:
            lines.append(f"    → {s}")
        if analysis["trace_path"]:
            lines.append(f"  Trace 文件：{analysis['trace_path']}")

    lines.append(
        f"本路进度：已处理 {stats['processed']}/{stats['total']} ｜ "
        f"✅通过 {stats['solved']} ｜ ⚠️待复核 {stats['review']} ｜ "
        f"❌未解出 {stats['failed']} ｜ ⏳待做 {stats['pending']}"
    )
    lines.append("=" * 76)

    event = {
        "ts": finished,
        "mode": track.mode,
        "tag": track.tag,
        "qid": qid,
        "is_update": is_update,
        "category": cat,
        "status": rec.get("status", ""),
        "verdict": verdict,
        "answer": answer,
        "draft_answer": draft_ans,
        "elapsed_min": elapsed,
        "question": question,
        "evidence": ev[:400],
        "stats": stats,
        "analysis": analysis,
    }
    return "\n".join(lines), event


def append_outputs(text: str, event: dict[str, Any], events_file: Path | None, report_file: Path | None) -> None:
    if report_file:
        try:
            report_file.parent.mkdir(parents=True, exist_ok=True)
            with report_file.open("a", encoding="utf-8") as f:
                f.write(text + "\n")
        except Exception:
            pass
    if events_file:
        try:
            events_file.parent.mkdir(parents=True, exist_ok=True)
            with events_file.open("a", encoding="utf-8") as f:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")
        except Exception:
            pass


def poll_log_delta(track: Track, verbose_steps: bool = False) -> list[str]:
    if not track.log_path.exists():
        return []
    messages: list[str] = []
    try:
        data = track.log_path.read_bytes()
        if len(data) < track.log_offset:
            # 日志被重建或截断
            track.log_offset = 0
        if len(data) == track.log_offset:
            return []
        chunk = data[track.log_offset:].decode("utf-8", errors="replace")
        track.log_offset = len(data)
        for raw_ln in chunk.splitlines():
            ln = raw_ln.strip()
            if not ln:
                continue
            track.last_log_line = ln
            m_start = re.search(r"\[\*\]\s+开始\s+([A-Za-z0-9_-]+)", ln)
            if m_start:
                track.current_qid = m_start.group(1)
                track.current_step = "Step 0"
                track.done_banner_seen = False
                messages.append(f"[{datetime.now().strftime('%H:%M:%S')}] [{track.mode}] ▶ 开始解题 {track.current_qid}")
                continue
            m_step = re.search(r"\[Step\s+(\d+)\]\s+tools=(.+)", ln)
            if m_step:
                track.current_step = f"Step {m_step.group(1)} {m_step.group(2)}"
                if verbose_steps:
                    messages.append(f"[{datetime.now().strftime('%H:%M:%S')}] [{track.mode}]   {track.current_qid} {track.current_step}")
                continue
            if "[DONE] 全部完成" in ln:
                track.done_banner_seen = True
                messages.append(f"[{datetime.now().strftime('%H:%M:%S')}] [{track.mode}] 🏁 日志提示本轮全部完成")
                continue
            if verbose_steps and ("[Final]" in ln or "[Review]" in ln or "[OK]" in ln or "Error" in ln):
                messages.append(f"[{datetime.now().strftime('%H:%M:%S')}] [{track.mode}]   {ln}")
    except Exception:
        pass
    return messages


def print_snapshot(tracks: list[Track], panel_status: dict[str, Any], running_map: dict[str, str]) -> None:
    now_s = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    env = panel_status.get("env") or {}
    llm_info = "不可达"
    if env:
        llm_info = f"{'在线' if env.get('llm_ok') else '离线'} | 槽位 {env.get('slots_busy', 0)}/{env.get('slots_total', 0)}"
    print(f"\n[{now_s}] 检材刷题监控启动 | 面板/LLM: {llm_info}")
    for t in tracks:
        stats = get_track_stats(t)
        run_state = f"运行中 ({running_map[t.mode]})" if t.mode in running_map else "未检测到 agent.py 运行"
        ext_ok = (
            (t.run_dir / "work" / "ext" / "PCAP_SUMMARY.txt").exists()
            or (t.run_dir / "work" / "ext" / "MANIFEST.txt").exists()
            or (t.run_dir / "work" / "ext" / "LINUX_SUMMARY.txt").exists()
            or (t.run_dir / "work" / "ext").exists()
        )
        print(
            f"  - {t.label()} | 进程: {run_state} | 预提取: {'已就绪' if ext_ok else '未完成'}\n"
            f"    进度: {stats['processed']}/{stats['total']} "
            f"(✅{stats['solved']} ⚠️{stats['review']} ❌{stats['failed']} ⏳{stats['pending']}) | "
            f"最近日志: {t.last_log_line[:85] or '无'}"
        )
        print(f"    结果文件: {t.results_path}")
    print("", flush=True)


def seed_seen_results(
    tracks: list[Track],
    report_existing: bool,
    events_file: Path | None,
    report_file: Path | None,
) -> int:
    emitted = 0
    for t in tracks:
        recs = _read_json_safe(t.results_path)
        if not isinstance(recs, list):
            continue
        for rec in recs:
            qid = str(rec.get("id") or "")
            if not qid:
                continue
            sig = _rec_signature(rec)
            t.seen_sigs[qid] = sig
            if report_existing:
                text, event = format_report(t, rec, is_update=False)
                print(text, flush=True)
                append_outputs(text, event, events_file, report_file)
                emitted += 1
    return emitted


def scan_new_results(
    tracks: list[Track],
    events_file: Path | None,
    report_file: Path | None,
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for t in tracks:
        if t.total_questions == 0:
            _load_track_questions(t)
        recs = _read_json_safe(t.results_path)
        if not isinstance(recs, list):
            continue
        for rec in recs:
            qid = str(rec.get("id") or "")
            if not qid:
                continue
            sig = _rec_signature(rec)
            prev_sig = t.seen_sigs.get(qid)
            if prev_sig == sig:
                continue
            is_update = prev_sig is not None
            t.seen_sigs[qid] = sig
            text, event = format_report(t, rec, is_update=is_update)
            print(text, flush=True)
            append_outputs(text, event, events_file, report_file)
            events.append(event)
    return events


def main() -> int:
    ap = argparse.ArgumentParser(description="实时监控流量检材与服务器检材刷题进度并分析未解出原因")
    ap.add_argument("--modes", default="net,server", help="要监控的检材模式，逗号分隔，默认 net,server")
    ap.add_argument("--net-tag", default="", help="手动指定流量检材对应的比赛 tag（默认自动选最新）")
    ap.add_argument("--server-tag", default="", help="手动指定服务器检材对应的比赛 tag（默认自动选最新）")
    ap.add_argument("--interval", type=float, default=3.0, help="轮询间隔秒数（默认 3.0）")
    ap.add_argument("--proc-check-interval", type=float, default=15.0, help="进程与槽位状态检测间隔秒数（默认 15.0）")
    ap.add_argument("--once", action="store_true", help="仅输出当前快照并退出（可配合 --report-existing）")
    ap.add_argument("--wait-next", action="store_true", help="阻塞等待直到至少有 1 道新题处理完成，输出汇报后退出")
    ap.add_argument("--wait-count", type=int, default=1, help="配合 --wait-next：等待多少道新题完成后退出（默认 1）")
    ap.add_argument("--report-existing", action="store_true", help="启动时也对已完成的题目输出完整汇报与失败分析")
    ap.add_argument("--verbose-steps", action="store_true", help="同时打印每道题的中间 Step 日志")
    ap.add_argument("--exit-when-done", action="store_true", help="当所有监控检材都处理完毕时自动退出")
    ap.add_argument("--events-file", default=str(DEFAULT_EVENTS_FILE), help="JSONL 事件输出路径")
    ap.add_argument("--report-file", default=str(DEFAULT_REPORT_FILE), help="文本汇报追加路径")
    ap.add_argument("--no-files", action="store_true", help="不写入 monitor_events.jsonl 和 monitor_report.log")
    args = ap.parse_args()

    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    overrides = {"net": args.net_tag, "server": args.server_tag}
    events_file = None if (args.no_files or not args.events_file) else Path(args.events_file)
    report_file = None if (args.no_files or not args.report_file) else Path(args.report_file)

    tracks = discover_tracks(modes, overrides)
    if not tracks:
        print(f"[!] 未在 {STATE_FILE} 中找到匹配的检材配置（modes={modes}）。", file=sys.stderr)
        return 1

    panel_status = fetch_panel_env()
    running_map = detect_running_modes(tracks, panel_status)
    print_snapshot(tracks, panel_status, running_map)

    seed_seen_results(tracks, report_existing=args.report_existing, events_file=events_file, report_file=report_file)

    if args.once:
        return 0

    wait_emitted = 0
    last_proc_check = time.time()
    prev_running_keys = set(running_map.keys())
    try:
        while True:
            # 定期检查进程/LLM 槽位，避免频繁调用 PowerShell
            now = time.time()
            if now - last_proc_check >= args.proc_check_interval:
                panel_status = fetch_panel_env()
                running_map = detect_running_modes(tracks, panel_status)
                cur_running_keys = set(running_map.keys())
                for m in sorted(cur_running_keys - prev_running_keys):
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] [{m}] 🚀 检测到开始运行：{running_map[m]}", flush=True)
                for m in sorted(prev_running_keys - cur_running_keys):
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] [{m}] ⏹ 进程已结束或停止", flush=True)
                prev_running_keys = cur_running_keys
                last_proc_check = now

            for t in tracks:
                for msg in poll_log_delta(t, verbose_steps=args.verbose_steps):
                    print(msg, flush=True)

            new_events = scan_new_results(tracks, events_file=events_file, report_file=report_file)
            if new_events:
                wait_emitted += len(new_events)
                if args.wait_next and wait_emitted >= args.wait_count:
                    return 0

            if args.exit_when_done:
                if all(get_track_stats(t)["pending"] == 0 and get_track_stats(t)["total"] > 0 for t in tracks):
                    print(f"\n[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] 所有监控检材已完成！", flush=True)
                    return 0

            time.sleep(max(0.5, args.interval))
    except KeyboardInterrupt:
        print("\n[!] 监控已手动停止。", flush=True)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
