#!/usr/bin/env python3
"""
100% offline universal competition question parser.
Supports:
  - Raw pasted text from browser exam platforms (handles bare number lines, 1./1、/(1)/【1】/第1题/Q1)
  - .txt / .md / .html / .docx / .pdf files
  - Single screenshot image OR screenshot folder (via win_ocr.py on Windows / macos_ocr.py on macOS)
"""
from __future__ import annotations

import argparse
import html
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".webp", ".heic", ".gif"}

MODE_LABELS = {
    "mobile": "手机取证",
    "comp": "计算机取证",
    "server": "服务器取证",
    "net": "网络流量分析",
    "prog": "程序功能分析",
}

# Match common Chinese & English exam question headers
Q_START_RE = re.compile(
    r"^\s*(?:"
    r"第\s*(\d{1,3})\s*题[：:.\s、)）]*"
    r"|题目\s*(\d{1,3})[：:.\s、)）]*"
    r"|Q(\d{1,3})[\s.．、:：)）]+"
    r"|[(\（\[\【]\s*(\d{1,3})\s*[)\）\]\】]\s*"
    r"|(\d{1,3})\s*[.．、)）:：]\s*"
    r"|(\d{1,3})\s+(?=[\u4e00-\u9fffA-Za-z])"
    r")"
)
BARE_NUM_RE = re.compile(r"^\s*(\d{1,3})\s*$")
OPT_LINE_RE = re.compile(r"^\s*([A-H])\s*[.．、:：)）]\s*(.+)$")
SECTION_HINTS = [
    ("mobile", ("手机取证", "移动终端", "安卓取证", "手机镜像", "移动设备")),
    ("net", ("网络流量", "流量分析", "流量取证", "数据包分析", "pcap")),
    ("server", ("服务器取证", "服务器镜像", "linux", "数据分析", "容器", "数据库取证")),
    ("prog", ("程序分析", "程序功能", "恶意程序", "逆向分析", "样本分析", "apk分析")),
    ("comp", ("计算机取证", "电子数据取证", "计算机镜像", "主机取证", "windows取证", "内存取证")),
]


class _HTMLTextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self._skip = False
        self._chunks: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "noscript"):
            self._skip = True
        elif tag in ("p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4"):
            self._chunks.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript"):
            self._skip = False
        elif tag in ("p", "div", "li", "tr", "h1", "h2", "h3", "h4"):
            self._chunks.append("\n")

    def handle_data(self, data):
        if not self._skip:
            self._chunks.append(data)

    def get_text(self) -> str:
        return html.unescape("".join(self._chunks))


def _ocr_path(p: Path) -> str:
    ocr_name = "win_ocr.py" if sys.platform == "win32" else "macos_ocr.py"
    ocr_script = ROOT / "scripts/common" / ocr_name
    res = subprocess.run(
        [PY, str(ocr_script), "--input", str(p)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"OCR 识别失败：{res.stderr[:300]}")
    lines = []
    for ln in res.stdout.splitlines():
        body = ln.split("\t", 1)[1] if "\t" in ln else ln
        for seg in body.split(" | "):
            seg = seg.strip()
            if seg:
                lines.append(seg)
    return "\n".join(lines)


def platform_paper(markup: str) -> str:
    """Convert the exported competition platform's question cards, excluding menus."""
    headers=list(re.finditer(r'<h4[^>]*>(\d+)\. \[(单选题|多选题|判断题|填空题)\]</h4>',markup))
    if len(headers)<2 or "question-content-wrapper" not in markup:
        return ""
    def plain(fragment):
        return html.unescape(re.sub(r"<[^>]*>","",re.sub(r"<br\s*/?>","\n",fragment,flags=re.I))).replace("\xa0"," ").strip()
    records=[]
    sections=[]
    for i,m in enumerate(headers):
        block=markup[m.end():headers[i+1].start() if i+1<len(headers) else len(markup)]
        n,kind=int(m[1]),m[2]
        score=re.search(r'question-content-wrapper">[^<]*?\((\d+)分\)',block)
        desc=re.search(r'<p>(.*?)</p>',block,re.S)
        if not score or not desc:
            return ""
        body=plain(desc[1]).replace("𠄘上题","承上题")
        prefix=""
        if "以下问题" in body:
            context,stem=body.split("以下问题",1)
            files=re.findall(r"[\w.-]+\.(?:zip|E01)\b",context+" ",flags=re.ASCII|re.I)
            if files and stem.strip():
                sections.append((n,files[-1]))
                prefix="案情进展与检材说明\n"+context+"以下问题\n"
                body=stem.strip()
        if body.startswith(("根据你综合多项通讯软件","根据你的信息警察查知")) and "\n" in body:
            context,body=body.split("\n",1)
            prefix="案情进展与检材说明\n"+context+"\n"
            body=body.strip()
        opts=[plain(v) for v in re.findall(r'class="el-[^"]*-option">(.*?)</div>',block,re.S)]
        if len(opts)==3 and "D:无法确认" in opts[2]:
            opts[2]=opts[2].replace("D:无法确认","").strip()
            opts.append("无法确认")
        tail=[f"{chr(65+j)}. {opt}" for j,opt in enumerate(opts)]
        if kind=="判断题": tail=["正确 错误"]
        if kind=="填空题": tail=["答："]
        records.append(prefix+f"{n:02d} {kind} {score[1]} 分\n"+body+"\n"+"\n".join(tail))
    intro=[]
    for j,(start,name) in enumerate(sections):
        end=sections[j+1][0]-1 if j+1<len(sections) else int(headers[-1][1])
        label="手机" if re.search(r"_mobile\.zip$|^chan_mh\.zip$",name,re.I) else "检材"
        intro.append(f"第{j+1}部分 {label}（{name}） 第 {start}–{end} 题")
    return "\n".join(intro+records)


def extract_text_from_source(source_path: str) -> str:
    p = Path(source_path).expanduser().resolve()
    if not p.exists():
        raise FileNotFoundError(f"路径不存在：{p}")

    if p.is_dir() or p.suffix.lower() in IMAGE_EXTS:
        return _ocr_path(p)

    ext = p.suffix.lower()
    if ext in {".txt", ".md", ".csv"}:
        return p.read_text(encoding="utf-8", errors="replace")
    if ext in {".html", ".htm"}:
        parser = _HTMLTextExtractor()
        markup=p.read_text(encoding="utf-8", errors="replace")
        paper=platform_paper(markup)
        if paper:
            return paper
        parser.feed(markup)
        return parser.get_text()
    if ext == ".docx":
        with zipfile.ZipFile(p) as zf:
            xml_bytes = zf.read("word/document.xml")
        root = ET.fromstring(xml_bytes)
        paras = []
        for para in root.iter():
            if para.tag.endswith("}p"):
                texts = [t.text for t in para.iter() if t.tag.endswith("}t") and t.text]
                if texts:
                    paras.append("".join(texts))
        return "\n".join(paras)
    if ext == ".pdf":
        # 1. Try pypdf (pure Python, works identically on Windows & macOS)
        try:
            import pypdf  # type: ignore
            reader = pypdf.PdfReader(str(p))
            txt = "\n".join((pg.extract_text() or "") for pg in reader.pages).strip()
            if txt:
                return txt
        except Exception:
            pass
        # 2. Try PyMuPDF (fitz)
        try:
            import fitz  # type: ignore
            doc = fitz.open(str(p))
            txt = "\n".join(pg.get_text() for pg in doc).strip()
            if txt:
                return txt
        except Exception:
            pass
        # 3. Try pdfplumber
        try:
            import pdfplumber  # type: ignore
            with pdfplumber.open(str(p)) as pdf:
                txt = "\n".join((pg.extract_text() or "") for pg in pdf.pages).strip()
            if txt:
                return txt
        except Exception:
            pass
        # 4. Try pdftotext CLI
        try:
            r = subprocess.run(["pdftotext", str(p), "-"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", check=False)
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout
        except Exception:
            pass
        raise RuntimeError("PDF 文本提取失败（可能是扫描版 PDF 或未装 pypdf）：请运行 01_赛前联网一键装环境.bat 安装 pypdf，或直接截图 Ctrl+V 粘贴 OCR")

    return p.read_text(encoding="utf-8", errors="replace")


def detect_section_mode(line: str) -> str | None:
    low = line.lower()
    if len(line.strip()) > 60 or re.search(r"[?？]|^(?:在|请|承上|接上|这个|此时|根据)",line):
        return None
    for mode, kws in SECTION_HINTS:
        if any(k in low for k in kws):
            return mode
    return None


def infer_mode_from_text(q_text: str, current_section: str) -> str:
    low = q_text.lower()
    # 1. Explicit evidence-type declarations always win over section headers & software keywords
    if any(k in low for k in ("手机镜像", "手机检材", "手机取证", "智能手机", "_mobile.zip")):
        return "mobile"
    if any(k in low for k in ("服务器镜像", "服务器检材")):
        return "server"
    if any(k in low for k in ("计算机镜像", "计算机检材", "windows检材", "windows镜像")):
        return "comp"
    if any(k in low for k in ("流量包", "流量检材")):
        return "net"
    if any(k in low for k in ("程序检材", "恶意程序", "木马样本")):
        return "prog"
    # 2. If already inside an explicit section heading (e.g. "服务器取证"), keep it — don't let generic words like "微信"/"数据包" hijack it!
    if current_section in MODE_LABELS:
        return current_section
    # 3. Secondary content/software keywords (only when no section heading is active)
    if any(k in low for k in ("pcap", "攻击者", "wireshark", "木马通信", "c2", "数据包")):
        return "net"
    if any(k in low for k in ("智能手机","手机备份","iphone","icloud","whatsapp","wechat","apple id","imei","iccid","_mobile.zip","微信", "相册", "通讯录", "短信", "通话记录", "apk", "安卓")):
        return "mobile"
    if any(k in low for k in ("linux", "centos", "ubuntu", "esxi", "exsi", "docker", "nginx", "mysql", "redis", "nas", "samba", "web服务器", "远程服务器", "服务器", "虚拟机")):
        return "server"
    if any(k in low for k in ("逆向", "反编译", "加壳", "脱壳")):
        return "prog"
    if any(k in low for k in ("windows", "注册表", "桌面", "回收站", "浏览器历史", "内存镜像")):
        return "comp"
    return "comp"



FOLLOW = ("𠄘上题", "承上题", "承上问", "接上题", "接上问", "承接上题", "同上题", "上一题")
EXAM_HEADER = re.compile(r"^(\d{1,3})\s*(单选题|多选题|填空题|判断题|简答题)\s*(\d+)\s*分\s*$")
SECTION_FILE = re.compile(r"第[一二三四五六七八九十\d]+部分.*?[（(]([^()（）]+\.(?:zip|e01|bin|7z|pcapng|pcap))[）)].*?第\s*(\d+)\s*[-–—~至]\s*(\d+)\s*题",re.I)


def matching_paths(name,paths):
    if not name:
        return list(paths)
    def canonical(s):
        return re.sub(r"_mobile(?=\.zip$)", "", re.sub(r"^ap\d+_", "", Path(s).name.lower()))
    exact=[p for p in paths if Path(p).name.casefold()==name.casefold()]
    matches=exact or [p for p in paths if canonical(p)==canonical(name)]
    return matches if len(matches)==1 else []


def scoped_paths(q,candidates):
    paths=matching_paths(q.get("source_name"),candidates)
    if paths and q.get("source_name","").lower()=="leung_yl_usb.e01" and 93<=q["index"]<=96:
        paths=paths+[p for p in candidates if Path(p).name.casefold()=="iq_coin_type_transactions.zip"]
    return paths


def exam_items(text,force_mode):
    """Use typed, scored headers as the only boundaries in structured exam exports."""
    lines=[s.strip() for s in text.splitlines() if s.strip()]
    if not any(EXAM_HEADER.fullmatch(s) for s in lines):
        return []
    sections={}
    for s in lines:
        m=SECTION_FILE.search(s)
        if m:
            name,lo,hi=m.groups()
            mode=("mobile" if "手机" in s or "_mobile." in name.lower() else
                  "comp" if name.lower().endswith(".e01") or "盘镜像" in s else infer_mode_from_text(s,""))
            for n in range(int(lo),int(hi)+1):
                sections[n]=(mode,name)
    items=[]
    current=None
    preface=[]
    context=False
    section=""
    for s in lines:
        if re.match(r"^(第\s*\d+\s*页\s*/\s*共|\d{4}年.*个人赛试题\s*全\s*\d+\s*题|—\s*全卷完)",s):
            continue
        if SECTION_FILE.search(s) or s in ("案情进展与检材说明","检材切换说明"):
            current=None
            preface=[]
            context=not SECTION_FILE.search(s)
            continue
        match=EXAM_HEADER.fullmatch(s)
        if match:
            n,kind,score=match.groups()
            mode,name=sections.get(int(n),(section,""))
            current=dict(index=int(n),kind=kind,points=int(score),mode=mode,source_name=name,
                         case_context="\n".join(preface),lines=[s])
            items.append(current)
            preface=[]
            context=False
        elif context:
            preface.append(s)
        elif len(s)<32 and not re.search(r"[?？]",s) and any(s==k or s.endswith("部分 "+k) for _,ks in SECTION_HINTS for k in ks):
            section=detect_section_mode(s) or ""
            current=None
        elif current is not None:
            current["lines"].append(s)
    for it in items:
        body="\n".join(it.pop("lines"))
        it["raw_body"]=body
        it["mode"]=force_mode if force_mode in MODE_LABELS else it["mode"] or infer_mode_from_text(body,"")
    return items


def issues_for(q):
    problems=[]
    stem=q["question"]
    stem=re.sub(r"^\d+\s*(?:单选题|填空题|多选题|判断题|简答题)\s*\d+\s*分","",stem).strip()
    stem=re.sub(r"^[（(](?:请以|请依照|答题格式|请用).*?[)）]\s*","",stem)
    if not re.sub(r"^(?:第?\d+题?[\s.、:：]*)?(?:答[:：]?)?$","",stem.strip()):
        problems.append("缺少有效题干")
    if q.get("kind") in ("单选题","多选题") and len(re.findall(r"(?:^|\s)[A-H][.．、:：)]",q["options"]))<2:
        problems.append("选项缺失")
    if q.get("source_name") and not q.get("abs_paths"):
        problems.append("未匹配检材 "+q["source_name"])
    if any(k in q["question"] for k in FOLLOW) and not q["previous"]:
        problems.append("缺少前置题")
    return problems



# Unnumbered exam tables may wrap inside a word, or concatenate two rows.
_FORMAT_END = re.compile(r"[\[【]\s*(?:标准\s*格\s*式|答题格式|答案格式|按照实际值|按实际值|格式\s*[:：])[^】\]]*[】\]]")
_TRACK_ANCHORS = (
    ("mobile", r"(?:分析|参考|查看|检查|提取)?(?:手机|移动终端|安卓|iphone)(?:镜像|检材|备份)"),
    ("comp", r"(?:windows|计算机|电脑|主机)(?:检材|镜像|取证)"),
    ("net", r"(?:流量包|流量检材|网络流量|pcap(?:ng)?|攻击机的?\s*ip|攻击者对参数|被控主机|攻击流量)"),
    ("server", r"(?:服务器(?:检材|镜像)|(?:exsi|esxi)虚拟化|nas服务器|web虚拟机|web服务器|卡密网站|服务器取证)"),
    ("prog", r"(?:程序检材|程序功能分析|逆向分析样本)"),
)


def unnumbered_items(text, force_mode):
    lines=[]
    for raw in text.splitlines():
        line=raw.strip()
        if not line or line in {"题干（必填）","题干(必填)","题干","题目内容","题目","序号"}:
            continue
        if re.fullmatch(r"第\s*\d+\s*页\s*/\s*共\s*\d+\s*页",line):
            continue
        if Q_START_RE.match(line) and not re.match(r"^\d{1,3}(?:[:：]\d{2}|[.]\d+[.]\d+|[-/]\d+[-/]\d+)",line):
            return []
        lines.append(line)
    if not lines:
        return []
    joined="\n".join(lines)
    ends=list(_FORMAT_END.finditer(joined))
    bodies=[]
    if len(ends)>=2:
        # A complete response-format bracket, not a newline or a question mark,
        # terminates a row, including a conditional instruction after the question.
        pos=0
        for end in ends:
            bodies.append(joined[pos:end.end()].strip())
            pos=end.end()
        if joined[pos:].strip():
            bodies.append(joined[pos:].strip())
    elif not ends and joined.count("？")>=2 and not any(OPT_LINE_RE.match(l) for l in lines):
        for line in lines:
            if bodies and not bodies[-1].endswith(("？","?")):
                bodies[-1]+="\n"+line
            else:
                bodies.append(line)
    else:
        return []
    if len(bodies)<2 or any(BARE_NUM_RE.fullmatch(b.splitlines()[0]) for b in bodies):
        return []
    result=[]
    section=""
    for block in bodies:
        first,sep,rest=block.partition("\n")
        if sep and len(first)<24 and "？" not in first and "?" not in first:
            title=re.sub(r"^第[一二三四五六七八九十\d]+部分\s*[:：、]?\s*","",first)
            category=next((m for m,keys in SECTION_HINTS if title in keys),None)
            if category:
                section=category
                block=rest
        body=re.sub(r"(?<=[A-Za-z])\n(?=[A-Za-z])"," ",block).replace("\n","")
        if not body:
            continue
        if force_mode in MODE_LABELS:
            mode=force_mode
        else:
            anchor=next((m for m,pat in _TRACK_ANCHORS if re.search(pat,body.split("？")[0],re.I)),None)
            if anchor and not body.startswith(FOLLOW):
                section=anchor
            mode=section or infer_mode_from_text(body,"")
        result.append(dict(index=len(result)+1,mode=mode,raw_body=body))
    return result


def parse_questions(
    raw_text: str,
    tag: str = "COMP",
    force_mode: str = "auto",
    evi_map: dict[str, list[str]] | None = None,
) -> list[dict]:
    """Parse pasted text / markdown / extracted PDF or OCR text into normalized question records."""
    evi_map = evi_map or {}
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")

    # Fast-path for existing checklist markdown format: ### Q1 ... ```text ... ```
    md_blocks = re.findall(r"###\s*Q(\d+)([^\n]*)\n(.*?)\n```text\n(.*?)\n```", text, re.S)
    parsed: list[dict] = []

    structured=exam_items(text,force_mode) if not md_blocks else []
    if not structured and not md_blocks:
        structured=unnumbered_items(text,force_mode)
    if structured:
        parsed=structured
    elif md_blocks:
        for qnum_s, _, meta, body in md_blocks:
            qnum = int(qnum_s)
            body = body.strip()
            mode = force_mode if force_mode in MODE_LABELS else infer_mode_from_text(meta + " " + body, "comp")
            parsed.append({"index": qnum, "mode": mode, "raw_body": body})
    else:
        current_section = force_mode if force_mode in MODE_LABELS else ""
        cur_num: int | None = None
        cur_lines: list[str] = []
        cur_mode: str = current_section

        def flush():
            nonlocal cur_num, cur_lines, cur_mode
            if cur_num is not None and cur_lines:
                body = "\n".join(cur_lines).strip()
                # Ignore bare-number-only lines that had no question text attached
                if body and not BARE_NUM_RE.match(body):
                    mode = force_mode if force_mode in MODE_LABELS else infer_mode_from_text(body, cur_mode)
                    parsed.append({"index": cur_num, "mode": mode, "raw_body": body})
            cur_num = None
            cur_lines = []

        raw_lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        i = 0
        while i < len(raw_lines):
            s = raw_lines[i]
            # Skip common exam platform UI & table header noise lines
            if s in {
                "单选题", "多选题", "填空题", "简答题", "判断题", "提交", "保存", "上一题", "下一题",
                "已答", "未答", "收藏", "标记", "题干", "题干（必填）", "题干(必填)", "题目", "题目内容", "试题内容", "序号",
            }:
                i += 1
                continue
            if re.match(r"^(?:分值|本题|共)\s*[：:]?\s*\d+(?:\.\d+)?\s*[分题]?$", s):
                i += 1
                continue

            sec = detect_section_mode(s)
            if sec and not Q_START_RE.match(s) and not BARE_NUM_RE.match(s):
                current_section = sec
                i += 1
                continue

            # Case 1: bare number line (e.g. "12" followed by question text on next line)
            bm = BARE_NUM_RE.match(s)
            if bm and i + 1 < len(raw_lines):
                qnum = int(bm.group(1))
                nxt = raw_lines[i + 1]
                if 1 <= qnum <= 300 and len(nxt) >= 4 and not BARE_NUM_RE.match(nxt) and not OPT_LINE_RE.match(nxt):
                    flush()
                    cur_num = qnum
                    cur_mode = current_section
                    cur_lines = [f"{qnum}. {nxt}"]
                    i += 2
                    continue

            # Case 2: numbered question header
            m = None if re.match(r"^\d{1,3}(?:[:：]\d{2}|[.]\d+[.]\d+|[-/]\d+[-/]\d+)",s) else Q_START_RE.match(s)
            if m:
                qnum = int(next(g for g in m.groups() if g is not None))
                if 1 <= qnum <= 300:
                    # Avoid splitting if current question is empty or if this looks like an option/sub-number
                    flush()
                    cur_num = qnum
                    cur_mode = current_section
                    cur_lines = [s]
                    i += 1
                    continue

            if cur_num is not None:
                cur_lines.append(s)
            i += 1
        flush()

        # Fallback: unnumbered questions (either Excel/PDF table export with 1 question per line, or single screenshot OCR)
        if not parsed and raw_lines:
            noise_hdrs = {
                "单选题", "多选题", "填空题", "简答题", "判断题", "提交", "保存", "上一题", "下一题",
                "已答", "未答", "收藏", "标记", "题干", "题干（必填）", "题干(必填)", "题目", "题目内容", "试题内容", "序号",
            }
            clean_lines: list[str] = []
            for ln in raw_lines:
                if ln in noise_hdrs or re.match(r"^(?:分值|本题|共)\s*[：:]?\s*\d+(?:\.\d+)?\s*[分题]?$", ln):
                    continue
                clean_lines.append(ln)

            def _looks_like_standalone_q(ln: str) -> bool:
                if OPT_LINE_RE.match(ln) or len(ln) < 8:
                    return False
                return bool(re.search(r"[？?]|\[(?:标准格式|按照|格式)|请问|是什么|是多少|为多少|哪[个些里种]|分析.*镜像|分析.*流量|分析.*服务器", ln))

            q_like_cnt = sum(1 for ln in clean_lines if _looks_like_standalone_q(ln))
            if q_like_cnt >= 2:
                # Multi-question unnumbered list (e.g. Excel/PDF table export without 1./2./3. prefix)
                u_sec = force_mode if force_mode in MODE_LABELS else ""
                u_cur: list[str] = []
                u_mode = u_sec
                u_idx = 0

                def _u_flush():
                    nonlocal u_cur, u_idx
                    if u_cur:
                        body = "\n".join(u_cur).strip()
                        if body:
                            u_idx += 1
                            mode = force_mode if force_mode in MODE_LABELS else infer_mode_from_text(body, u_mode)
                            parsed.append({"index": u_idx, "mode": mode, "raw_body": body})
                    u_cur = []

                for ln in clean_lines:
                    sec = detect_section_mode(ln)
                    if sec and not _looks_like_standalone_q(ln):
                        _u_flush()
                        u_sec = sec
                        continue
                    if OPT_LINE_RE.match(ln):
                        if u_cur:
                            u_cur.append(ln)
                        continue
                    if _looks_like_standalone_q(ln):
                        _u_flush()
                        u_mode = u_sec
                        u_cur = [ln]
                    else:
                        if u_cur:
                            u_cur.append(ln)
                        else:
                            u_mode = u_sec
                            u_cur = [ln]
                _u_flush()
            elif clean_lines:
                merged = "\n".join(clean_lines).strip()
                if len(merged) >= 4:
                    mode = force_mode if force_mode in MODE_LABELS else infer_mode_from_text(merged, current_section)
                    parsed.append({"index": 1, "mode": mode, "raw_body": merged})

    # Build normalized agent.py records with previous-question chain linking
    prefix = re.sub(r"[^A-Za-z0-9]", "", tag.upper())[:10] or "EXAM"
    out: list[dict] = []
    prev_by_mode: dict[str, dict] = {}
    prev_global: dict | None = None
    seen_ids: set[str] = set()
    # Detect whether raw question numbers restart/collide across sections (e.g. each evidence track starts at 1.)
    raw_nums = [it["index"] for it in parsed]
    has_dup_nums = len(raw_nums) != len(set(raw_nums))

    for seq, item in enumerate(parsed, 1):
        qnum = item["index"]
        mode = item["mode"]
        raw_body = item["raw_body"]

        # Follow-up questions ("接上题"/"承接上题") inherit the previous question's mode in auto mode
        if force_mode not in MODE_LABELS and prev_global is not None:
            if not item.get("source_name") and any(k in raw_body for k in FOLLOW):
                mode = prev_global["mode"]

        stem_lines: list[str] = []
        opt_lines: list[str] = []
        for ln in raw_body.splitlines():
            if OPT_LINE_RE.match(ln):
                opt_lines.append(ln.strip())
            else:
                stem_lines.append(ln.strip())

        question = " ".join(stem_lines).strip()
        options = "\n".join(opt_lines).strip()

        # Assign globally unique ID without overwriting earlier tracks
        cand_id = f"{prefix}-{mode.upper()}-Q{qnum:02d}" if has_dup_nums or structured else f"{prefix}-Q{qnum:02d}"
        if cand_id in seen_ids:
            n = seq
            while f"{prefix}-{mode.upper()}-Q{n:02d}" in seen_ids:
                n += 1
            cand_id = f"{prefix}-{mode.upper()}-Q{n:02d}"
        seen_ids.add(cand_id)
        qid = cand_id
        out_index = seq if has_dup_nums else qnum

        prev_str = ""
        related=(item.get("source_name","").lower(),qnum) in {("chan_mh.zip",17),("leung_yl_mobile.zip",66)}
        if related or any(k in question for k in FOLLOW+("上述",)):
            p_item = prev_global if structured else prev_by_mode.get(mode) or prev_global
            if structured and p_item and (p_item["index"]!=qnum-1 or p_item.get("source_name")!=item.get("source_name")):
                p_item=None
            if p_item:
                prev_str = f"前置题 {p_item['id']}：{p_item['question']}"

        paths = scoped_paths(item,evi_map.get(mode, []))
        if item.get("source_name") and mode=="mobile" and paths:
            item["mobile_ext"]="work/ext" if paths[0]==evi_map[mode][0] else "work/ext/sources/"+Path(paths[0]).name
        mat_names = ", ".join(Path(p).name for p in paths[:2]) if paths else "待绑定检材"
        rec = {
            "index": out_index,
            "id": qid,
            "mode": mode,
            "material": f"{prefix}-{mode.upper()}",
            "material_name": f"{prefix}-{mode.upper()} | {MODE_LABELS.get(mode, mode)} ({mat_names})",
            "event": tag,
            "question": question,
            "options": options,
            "question_full": raw_body,
            "previous": prev_str,
            "abs_paths": paths,
        }
        rec.update({k:item[k] for k in ("source_name","case_context","points","kind","mobile_ext") if k in item})
        if rec.get("kind")=="判断题" and rec["question"].endswith("正确 错误"):
            rec["options"]="正确 错误"
            rec["question"]=rec["question"][:-5].strip()
        rec["warnings"]=issues_for(rec)
        out.append(rec)
        prev_by_mode[mode] = rec
        prev_global = rec

    if structured:
        expected=re.search(r"总题数[：:]\s*(\d+)",text)
        if expected and (len(out)!=int(expected[1]) or raw_nums!=list(range(1,int(expected[1])+1))):
            out[0]["warnings"].append("题号缺失、重复或数量与卷首不符")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="Universal offline competition question parser")
    ap.add_argument("--source", default="", help="Path to .txt/.md/.html/.docx/.pdf, image, or screenshot folder")
    ap.add_argument("--tag", default="EXAM", help="Competition tag")
    ap.add_argument("--mode", default="auto", choices=["auto", "mobile", "comp", "server", "net", "prog"])
    args = ap.parse_args()

    raw = extract_text_from_source(args.source) if args.source else sys.stdin.read()
    recs = parse_questions(raw, tag=args.tag, force_mode=args.mode)
    print(json.dumps(recs, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
