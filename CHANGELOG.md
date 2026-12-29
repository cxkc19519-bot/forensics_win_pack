# Forensics Windows Teammate Pack — 版本更新说明（CHANGELOG）

> 每次收到队长新包时，先看最顶部最新一条，3 秒确认改了什么以及是否需要重装环境。

---

## v2026.12.22-r6（当前最新版 · 2026-12-22 12:27）
- **是否需要重跑 `01_install_env.bat`**：**否**
- **是否更新了 WorkBuddy 记忆/技能（`.workbuddy/`）**：**是**（覆盖解压后，请在 WorkBuddy 中**新开会话**即可自动加载新规则）
- **是否需要改 WorkBuddy 全局设置（`models.json`）**：**否**
- **本次更新内容**：
  1. 同步更新 `.workbuddy/memory/MEMORY.md`，补充「主实体跨会话聚合铁律」（与 `agent.py` 保持 100% 一致，防止单题回溯时只数单条会话漏统计）。
  2. 修复 `scripts/common/bin_triage.py` 硬编码 macOS Python 路径的问题，改为自动使用当前 `sys.executable`。

---

## v2026.12.22-r5（2026-12-22 12:24）
- **是否需要重跑 `01_install_env.bat`**：**不需要**（直接覆盖解压后双击 `03_start_panel.bat` 即可）。
- **本次新增 / 修复**：
  1. **修复无题号表格/PDF 题单合并成 1 题的 Bug**（`offline_agent/question_parser.py`）：
     - 自动过滤 `题干（必填）`、`题目内容` 等表格表头；
     - 无 `1./2./3.` 编号的多行题单现已自动按独立题干逐题切分，并逐题独立归类 `mobile`/`comp`/`server`/`net`/`prog`。
  2. **新增主实体跨会话聚合通用规则**（`offline_agent/agent.py`）：
     - 题干以时间/关键词定位“某用户/账号/IP”并问“其一共/总计多少次”时，强制反查主实体 ID 做全表跨会话聚合，不再只数命中的单条会话。
  3. **新增版本标识与更新说明**：根目录新增 `VERSION.txt` 与本文件 `CHANGELOG.md`。

---

## v2026.12.22-r4（2026-12-22 12:05）
- **是否需要重跑 `01_install_env.bat`**：不需要。
- **更新内容**：
  1. **强化 `agent.py` 防卡死与收敛能力**：
     - 超时跳出后不再误跳过强制结算（只要 LLM 未断连必做 1 次 `forced submit_answer`）；
     - 新增 `75%` 耗时倒计时提醒；
     - 单条命令超时自动受限于整题剩余秒数；
     - 连续 4 次命令无有效输出或报错时自动触发破局提醒。

---

## v2026.12.22-r3（2026-12-22 11:54）
- **是否需要重跑 `01_install_env.bat`**：如未装过 `pypdf` 建议跑一次，已装过则不用。
- **更新内容**：
  1. **彻底解决 Windows 解压中文文件名乱码及丢失 `.bat` 的问题**：
     - 全部顶层脚本改为纯英文文件名：`01_install_env.bat`、`02_test_mac_llm.bat`、`03_start_panel.bat`、`README_WINDOWS.md`；
     - `.bat` 统一转为 Windows `CRLF (\r\n)` + `chcp 65001 >nul` + 纯英文提示；
     - 改用 Python `zipfile`（标准 UTF-8 标志位 `0x800`）打包。
  2. **修复多检材 PDF 重号覆盖 & 逐题粘贴覆盖旧题**（`question_parser.py` + `panel.py`）。

---

## v2026.12.22-r2（2026-12-22 10:34）
- **更新内容**：
  1. 修复 `agent.py` 缺少 `import sys` / `import shutil` 及硬编码路径问题；
  2. 修复 `panel.py` 调用 `comp`/`server` 预提取参数不匹配与日志文件句柄泄漏；
  3. 修复 `panel.py` 重启后丢失后台运行状态导致双跑串日志的问题（新增进程级防重）。

---

## v2026.12.22-r1（2026-12-22 10:24）
- 初始跨平台 Windows 队友包发布（离线指挥台 8788 + `win_ocr.py` RapidOCR + 全部离线分析脚本）。
