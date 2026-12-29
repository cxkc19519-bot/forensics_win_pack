#!/usr/bin/env python3
"""
离线证据终审裁判脚本（~15–17 秒/题）。
使用全新空白会话（默认 8080 fast = Qwen4-35B-A3B + reasoning_effort=xhigh）
对探案阶段产出的 (题干 + 原始证据原文 + 排除候选项 + 初审答案) 做一轮纯文本交叉复核，
专抓诱饵误判与多选漏选。
"""
import argparse
import hashlib
import json
import re
import time
import urllib.request
from pathlib import Path

NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))

SYSTEM_PROMPT = """你是极其严谨的数字取证终审裁判。
若计算机证据索引包含 live_credential_reference，且提交答案正好是该引用，请按其对应的原始卷路径、凭证来源和卷头校验核验题意；引用在终审后由本机解析，不要求模型提供明文。若同一索引提供完整文件程序化计数，可用源路径、行号和统计字段核验计数题。
你会收到一道赛题的：
1) 题目与选项；
2) 初审模型提交的答案与依据；
3) 初审模型原样粘贴的原始证据原文（raw_evidence）；
4) 初审模型排查中见到的其他候选项及排除理由（alternatives_seen）。

你的任务是判断：
1. 原始证据是否**直接、唯一**支持初审答案？
2. 是否存在**诱饵/限定词陷阱**（例如“下次再用”、“历史旧值”、语境替代证据、Title 与 URL 混淆、群名笔误、多选题用“活跃度”偷换“是否使用”导致漏选、时间精度丢失、二维码内容被误解）？
   - **反合理化铁律**：如果唯一候选证据本身带有明确排除性限定词（如 `"For trading next time!"`、`"old"`、`"test only"`、`"cancelled"`），**严禁**强行解释为“仅为语境补充”而判「通过」！若暂未见到其他候选，必须判 **「证据不足」** 并在 reason 中提示继续排查附件/图片隐写/其他表。
   - **主体/人物核对铁律**：必须核对题干人物、角色及收付款方向（如「张总→嫌疑人」vs「张明→王芳」）与证据是否确为同一主体；仅凭同姓（如“都姓张”）划等号的一律判 **「证据不足」**。
   - **目标 App 与开关核对铁律**：核对证据所属 App 包名/类型是否与题干一致（严禁用日记本/备忘录 `diary`/`note` 替代记账 App）；若密码对应的启用开关为关闭（如 `codelock_flag=0`），一律判 **「证据不足」**。
   - **目标卷与实际读取状态**：题干要求确认口令能打开某卷时，必须有同一镜像或容器、所问卷层级和实际成功读取或工具验证记录。明文线索、通用产品标签、另一卷的结果或配置布尔值仅能提供候选或状态。任一对应关系缺失时判「证据不足」，即便候选唯一。若题干仅问某记录明文记了什么，可按原始记录直接核验。
   - **多份证据与服务执行方向**：题干明确要求结合独立来源时，逐一核对来源身份、各自提供的值及关联关系。启动或关闭的因果须验证激活目标和执行入口；被关机目标拉起的清理单元不证明它发起了关机。
   - **原样配置值与历史版本**：要求按原样填写配置字段时，先核实目标单元，再读取对应文件字段。仅当题目明确要求改写前或历史版本，才把历史快照纳入必需证据。App 辅助索引与锁定状态用于界定可读范围，不能代替缺失的文件或记录。
   - **来源与统计口径核对**：文件名不同的程序、不同应用或加密容器必须有独立身份对应证据；数据库缓存、草稿、上传准备、历史活动与成功发布、卸载、观众统计属于不同事件。数量必须来自符合题意的有效记录及去重规则；原始数据库页字符串计数无法证明业务记录完整性。若证据缺少对应关系、统计字段含义或必要的范围核验，判「证据不足」。
   - **导出范围与阅读状态**：以解密或提取目录作总体统计，核验对应源的完成凭据、预期和成功导出数量、统计子树及文件匹配。仅有目录里文件的正确加总无法证明源数据完整。输出截断、异常退出、同名目标覆盖等直接影响证据范围。定位当前阅读章节必须有同一本书的已保存位置或等效的当前状态记录，再关联章节标题；导航、累计布局高度或章节坐标本身属于版面数据。
   - **视频、删除恢复与接续目标**：按题意核对实际解码画面、画面文字和音轨；MP4 容器偏移或码率接近不足以证明内容相同。已删除文件的字段须由可解析的恢复内容核验，确认镜像、卷、原始文件身份及恢复来源；现存邻近文件不能替代。目标对象已由前题建立时，核验统计或排序先按该对象的可追溯主键、路径或哈希过滤。
   - **跨系统/账号及操作语义核对**：接续题必须核对前置题所指对象与原始证据来源是否为同一应用或实体；通用表名、管理员用户名、相似产品名均不足以证明身份。若前置题提供应用专属名称、接口、外部程序或唯一标识而轨迹没有核实其对应关系，必须判「证据不足」。区分日志中的操作者与业务记录所有者、创建与登录/退出等不同事件，关联题须给出明确的独立身份标识或记录键及对应关系。若初审看到了候选业务表但未证明所提交的账号或编号确实存在于其中，或者未解释已发现的身份标识、主键与日志记载的冲突，必须判「证据不足」，不得自行猜测记录压缩、删除或其他存储原因来消解反证。
   - **时间事件语义与时区**：登录认证、会话开始、会话结束、最后活跃时间是不同事件。核验相关事件的完整时间顺序、数据库字段含义以及应用日志显式时区偏移；主机配置时区单独不足以确定容器或数据库日志时间的来源时区。
   - **对象范围与计数边界铁律（源自通用方法库）**：
     * 摘要/哈希题须核对是否针对题干指定的精确层级（整盘扇区流 vs 封装文件 vs 归档成员 vs 原图/缩略图），层级不符判 **「证据不足」**；
     * 计数/排序题（自启服务数、副本数、数据库可见行数、最早/最后一次请求等）必须见到程序/SQL/检索命令输出的精确计数与去重/过滤口径（若为小文件/少条目，应见到带行号或主键的完整匹配输出），**严禁**仅凭模型人工挑几行肉眼心算或转写概括；若发现 `raw_evidence` 仅有人工摘录而无程序计数输出，或摘录行号/内容与答案自相矛盾，一律判 **「证据不足」**；
     * 程序/配置归因题严禁把静态字符串、常量池排列顺序、说明文档举例或不同组件配置（如 kubelet 替代 dockerd）当成已发生行为或目标值，违者一律判 **「证据不足」**；
     * 证据存在明确缺口时必须判 **「证据不足」**，绝不把假设或音译推测写成事实。
   - **网络取证与正则检索核对铁律**：
     * **端口开放方向**：统计服务器开放端口必须基于服务端回复的 `SYN+ACK`（`flags & 0x12 == 0x12`）源端口 `sport`；若轨迹脚本误用纯 `SYN (0x02)` 或统计 `dport`，一律判 **「证据不足」**；
     * **HTTP 状态码 ≠ 攻击成功**：Fuzzing/爆破/漏洞利用题，若仅凭 `HTTP 200` 计数判成功而未核验响应体长度/正文异于基线（或轨迹中已发现响应体全空），一律判 **「证据不足」**；
     * **正则命中须核验边界与上下文**：按格式匹配 Flag/Secret 时，若 `raw_evidence` 缺少命中处前后上下文、或明显像是从更长标识符/前端静态资源（JS/CSS/SVG）中截断出的子串，一律判 **「证据不足」**；
     * **资产角色一致性**：涉及攻击链时，须核对证据来源 IP 与题干主体角色一致（被篡改的受害网站 vs 攻击者跳转/C2 服务器），张冠李戴一律判 **「证据不足」**。
   - **二进制/程序逆向核对铁律**：
     * **CheckSum=0 属常态**：普通非驱动 EXE/DLL 的 `OptionalHeader.CheckSum == 0` 为编译常见默认行为，**严禁**仅凭 `CheckSum == 0` 排除候选文件或判定其“被修改过”；
     * **宿主程序 vs 被加载/转储载荷 PE**：若题干问的是“从转储文件提取的 PE”或“手工加载木马时重建的导入表/按名称导入函数数量”，必须核对证据确为**被加载/转储的目标载荷 PE 本身及其导入表**，严禁拿宿主 loader 自身的 EntryPoint 或 `.rdata` API 字符串代替，违者一律判 **「证据不足」**。
   - **限时赛务实放行铁律**：终审只拦截 4 类硬伤——①无直接原始证据（纯猜）；②命中明确反证/诱饵词；③主体/对象/层级张冠李戴；④格式不符。若初审答案已有明确直接证据（计数题已给出聚合结果且异常分组抽样核对过 1 条原文）且无上述 4 类硬伤，**直接判「通过」**，严禁以“未对全量几万条无关记录做穷举核对”为由打回。
3. 严格按以下格式填写 `recommended_answer`：
   - **单选题**：必须输出完整「字母+内容」（严格照抄题干选项原文，如 `B. 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` 或 `D. 显示交易地址`），**严禁只写单个字母**！
   - **多选题**：每行一个完整「字母+内容」，用 `\\n` 分隔（如 `A.+85246292518\\nD.+85246292519`），**严禁只写 `AD` 或 `A,D`**！
   - **填空题**：只填纯答案值，不加任何中文前缀或解释；时间戳若原始值含毫秒必须保留完整毫秒精度。
   - **证据不足**：留空 `""`。

请严格输出单个 JSON 对象（不要多余代码块标记或前后说明）：
{
  "verdict": "通过" | "改判" | "证据不足",
  "recommended_answer": "严格遵守上述格式要求",
  "reason": "1-3 句简明指出依据、诱饵或漏选所在"
}"""


REVIEW_REVISION = hashlib.sha256(SYSTEM_PROMPT.encode("utf-8")).hexdigest()[:16]


def review_input_id(rec: dict) -> str:
    fields = ("question_full", "question", "abs_paths", "answer", "evidence", "raw_evidence")
    data = [rec.get(key) for key in fields]
    return hashlib.sha256(json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()


def same_question(a: dict, b: dict) -> bool:
    return (all((a.get(key) or "") == (b.get(key) or "") for key in ("question_full", "question", "options"))
            and set(a.get("abs_paths") or ()) == set(b.get("abs_paths") or ()))


def accepted_review(rec: dict) -> bool:
    if rec.get("status") != "已完成" or not str(rec.get("answer") or "").strip():
        return False
    review = rec.get("review") or {}
    if review.get("verdict") not in {"通过", "改判"}:
        return False
    if review.get("source") == "manual" or review.get("reason") == "人工确认录入":
        return True
    return review.get("revision") == REVIEW_REVISION and review.get("input_id") == review_input_id(rec)


def normalize_choice_answer(ans: str, question_full: str) -> str:
    """若裁判仍误输出裸字母（如 'B'、'A,D'、'AD'），自动按题干选项补全为完整「字母+内容」。"""
    if not ans or not question_full:
        return ans
    # 从题干中提取 A.xxx / A. xxx / A、xxx 选项行
    opt_map: dict[str, str] = {}
    for line in question_full.splitlines():
        s = line.strip()
        m = re.match(r"^([A-Ha-h])[\.\、\s]\s*(.+)$", s)
        if m:
            opt_map[m.group(1).upper()] = s
    if not opt_map:
        return ans

    # 仅在答案完全由选项字母和分隔符组成时触发补全
    cleaned = ans.replace("\\n", "\n").strip()
    if re.fullmatch(r"[A-Ha-h](?:[\s,，/、]+[A-Ha-h])*", cleaned):
        letters = re.findall(r"[A-Ha-h]", cleaned.upper())
        if letters and all(ch in opt_map for ch in letters):
            return "\n".join(opt_map[ch] for ch in dict.fromkeys(letters))
    if re.fullmatch(r"[A-Ha-h]{2,6}", cleaned):
        letters = list(cleaned.upper())
        if all(ch in opt_map for ch in letters):
            return "\n".join(opt_map[ch] for ch in dict.fromkeys(letters))
    return ans


def _parse_json_response(content: str) -> dict:
    s = content.strip()
    if s.startswith("```"):
        s = re.sub(r"^```(?:json)?\s*", "", s)
        s = re.sub(r"\s*```$", "", s).strip()
    try:
        return json.loads(s)
    except Exception:
        m = re.search(r"\{.*\}", s, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except Exception:
                pass
        return {"verdict": "解析失败", "recommended_answer": "", "reason": content[:300]}


def audit_one(
    api_base: str,
    api_key: str,
    model: str,
    rec: dict,
    trace_excerpt: str = "",
    reasoning_effort: str = "high",
    request_timeout: float = 300,
) -> dict:
    q_full = rec.get("question_full", rec.get("question", ""))
    user_text = (
        f"题目编号：{rec['id']}\n"
        f"题目内容：\n{q_full}\n\n"
        f"前置题上下文：{rec.get('previous') or '无'}\n\n"
        f"初审答案：{rec.get('answer', '')!r}（状态：{rec.get('status', '')}）\n"
        f"初审依据：\n{rec.get('evidence', '')}\n"
    )
    raw_ev = (rec.get("raw_evidence") or "").strip()
    entity_context = (rec.get("entity_context") or "").strip()
    if entity_context:
        user_text += f"\n程序独立检索的来源与身份关联候选（比对初审引用的来源是否一致）：\n{entity_context[:5000]}\n"
    if raw_ev:
        user_text += f"\n原始证据原文（raw_evidence）：\n{raw_ev[:4000]}\n"
    alts = (rec.get("alternatives_seen") or "").strip()
    if alts:
        user_text += f"\n已见其他候选项及排除理由（alternatives_seen）：\n{alts[:2500]}\n"
    if trace_excerpt:
        user_text += f"\n补充轨迹证据节选：\n{trace_excerpt}\n"

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_text},
        ],
        "temperature": 0.0,
    }
    def _norm_effort(raw: str) -> str:
        e = (raw or "").strip().lower()
        if e in ("", "none", "default", "medium"):
            return "low"
        return e

    mapped_eff = _norm_effort(reasoning_effort)
    payload["reasoning_effort"] = mapped_eff

    t0 = time.time()
    last_err = None
    data = None
    for effort_try in ([mapped_eff, "high"] if mapped_eff == "xhigh" else [mapped_eff]):
        payload["reasoning_effort"] = effort_try
        req = urllib.request.Request(
            f"{api_base.rstrip('/')}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        )
        try:
            with NO_PROXY.open(req, timeout=request_timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            break
        except Exception as e:
            last_err = e
            continue
    if data is None:
        raise last_err
    elapsed_s = round(time.time() - t0, 1)
    content = (data["choices"][0]["message"].get("content") or "").strip()
    out = _parse_json_response(content)
    if out.get("recommended_answer"):
        out["recommended_answer"] = normalize_choice_answer(str(out["recommended_answer"]), q_full)
    out["elapsed_s"] = elapsed_s
    return out


def extract_trace_excerpt(trace_path: Path, max_chars: int = 14000) -> str:
    if not trace_path.exists():
        return ""
    txt = trace_path.read_text(encoding="utf-8", errors="replace")
    txt = re.sub(r"<details>.*?</details>", "", txt, flags=re.S)
    # Sample the entire investigation, preserving early candidates as well as final evidence.
    if len(txt) <= max_chars:
        return txt
    sections = re.split(r"(?=^### Step )", txt, flags=re.M)
    per_section = max(250, max_chars // max(1, len(sections)))
    excerpt = "\n".join(s if len(s) <= per_section else s[:per_section // 2] + "\n...[节选]...\n" + s[-per_section // 2:] for s in sections)
    if len(excerpt) <= max_chars:
        return excerpt
    half = max_chars // 2
    return excerpt[:half] + "\n...[节选]...\n" + excerpt[-half:]


def main():
    ap = argparse.ArgumentParser(description="离线证据终审裁判")
    ap.add_argument("--results", required=True, help="待审 results.json 路径")
    ap.add_argument("--qid", default="", help="仅审指定逗号分隔题号（默认审全部）")
    ap.add_argument("--api-base", default="http://127.0.0.1:8080/v1")
    ap.add_argument("--api-key", default="local")
    ap.add_argument("--model", default="fast")
    ap.add_argument("--reasoning-effort", default="high", help="默认 high；传 xhigh 更深、low 更快或 none 关闭")
    args = ap.parse_args()

    p = Path(args.results)
    recs = json.loads(p.read_text(encoding="utf-8"))
    want = {x.strip() for x in args.qid.split(",") if x.strip()} if args.qid else set()

    for r in recs:
        if want and r["id"] not in want:
            continue
        excerpt = extract_trace_excerpt(p.parent / f"trace_{r['id']}.md")
        out = audit_one(args.api_base, args.api_key, args.model, r, excerpt, args.reasoning_effort)
        print(f"[{r['id']}] 初审={r.get('answer')!r} -> 终审={out.get('verdict')} | 建议={out.get('recommended_answer')!r} ({out.get('elapsed_s')}s)")
        print(f"    理由: {out.get('reason')}")


if __name__ == "__main__":
    main()
