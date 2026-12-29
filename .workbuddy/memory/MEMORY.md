# 离线数字取证工作区核心上下文（Windows 队友版 · 自动注入）

- **本地模型**：局域网直连队长 Mac `http://<队长Mac_IP>:8080/v1`（模型 `fast`，无口令，6 路共享，单人同时只开 1～2 路）
- **Python 环境**：优先使用工作区 `.venv\Scripts\python.exe`（若无则用系统 `python`）

## 核心铁律（严禁违反）
1. **原始检材严格只读**：解压、脱壳、SQLite WAL 回放只在 `work\` 副本中进行，绝不修改原始检材。
2. **未知样本零执行**：绝不运行 `.exe/.dll/.elf/.apk/.bat/.ps1/.sh`，仅静态分析或静态脱壳。
3. **大清单必用高速检索**：优先用 `rg -i`（ripgrep）或 Python 检索大文件，避免慢速全量读取。
4. **陌生后缀先验魔数**：遇 `.npbk`/`.ldbk`/`.dat` 等先用 Python 读前 32 字节魔数或 `7z l` 验文件头（如夜神 `.npbk` 实为 ZIP 内含 `.vmdk`）。
5. **纯断网禁外网**：严禁 `curl`/Python 访问任何外网域名，查手机号归属地一律用离线库 `phone`（`import phone; phone.Phone().find("138...")`）。
6. **可执行样本必先静态分诊**：遇 `.exe/.dll/.elf` 必先跑 `scripts\common\bin_triage.py --input <样本>`（离线 DIE：自动查 PE/ELF 节表、识别魔改 UPX 计数并静态脱壳、区分外层壳与内层 PyInstaller）。
7. **直接采信内置脚本**：`scripts\common\` 与 `scripts\comp\common\` 下的解析脚本（含 `PCAP_SUMMARY.txt` 自动提取块）已验证可靠，命中字段即定案，**严禁**复读脚本源码或手写重复解码。

## Windows 常用离线工具与内置 CLI
- **E01/磁盘镜像直读（无需挂载）**：`.venv` 已装 `dissect.target` + `libewf-python`（`pyewf`）+ `libbde-python`（`pybde`），直接用 `from dissect.target import Target; t = Target.open(r'<镜像.E01>')` 只读遍历 `t.fs.path('/c:/...')` 或提取文件到 `work\`；若存在 BitLocker（`-FVE-FS-`）分区，先从 `work\ext\user_docs\` 找密钥，再用 `pybde.volume()` + `dissect.target.filesystems.ntfs.NtfsFilesystem(bv)` 解密直读。严禁运行 `pip install` 或搜索 `ewfmount`。
- **Python 离线库**：`dissect.target`（含 `dissect.ntfs`/`regf`/`eventlog`）、`libewf-python`（`pyewf`）、`volatility3`（`.venv\Scripts\vol.exe`）、`bcrypt`、`pykeepass`、`biplist`、`phone`、`msoffcrypto`/`olefile`、`pefile`、`pyelftools`、`capstone`、`xdis`、`scapy`、`dpkt`、`cryptography`、`pycryptodome`、`Pillow`、`rapidocr_onnxruntime`、`python-evtx`、`python-registry`、`pypdf`
- **系统 CLI 工具**：`7z`（7-Zip 解压/列清单）、`bsdtar`/`tar`、`sqlite3`、`upx`（静态脱壳）、`jadx`（APK 反编译）、`r2`（radare2 静态反汇编）、`exiftool`（元数据提取）
- **内置 `scripts\common\`**：
  - `win_ocr.py --input <图或目录>`（离线批量 OCR，抗倾斜/中文，优先于 tesseract）
  - `bin_triage.py --input <exe/elf>`（离线 DIE + 魔改 UPX 特征计数与自动静态脱壳）
  - `cs_beacon_parse.py --input <http_objects目录或文件>`（一键解 CS Watermark/license-id/C2/端口）
  - `pcap_summary.py --input <pcap> --out work\ext`（流量预分析 + 自动导出 HTTP 对象并解 CS）
  - `wal_dump.py`、`stego_scan.py`、`qr_decode.py`、`mmkv_dump.py`
- **内置 `scripts\comp\common\`**：`reg_summary.py`、`evtx_summary.py`、`ost_scan.py`、`prefetch_parse.py`、`rdp_bmc_parse.py`、`wechat_dat_decrypt.py`、`tracev3_scan.py`

## 高频避坑与速决标准
- **tshark 查开放端口**：导出 `-T fields -e tcp.srcport -e tcp.dstport -e tcp.flags`，按 `0x0012`（SYN,ACK）统计服务器发出包的 `tcp.srcport`。
- **PyInstaller 主脚本**：CArchive 解出的主脚本（`e3 00 00 00`）无 16 字节 `.pyc` 头，直接 `marshal.loads(raw)` + `dis.dis()` 反汇编。
- **题干 `[标准格式：X]` 仅是格式示例**，不是答案提示。
- **速决停手**：单值题见 **1 条**直接命中原始证据即定案；计数题须先核对计数对象层级（以时间/关键词定位“某用户/账号/IP/设备”问“其一共/总计多少次”时，必先反查主实体 ID 再全表跨会话聚合，严禁只数单条会话），且**严禁肉眼心算或手抄改写原文**——必须由程序（Python/`Select-String`/SQL）精确输出匹配项（含行号/ID）与总数并原样引用，聚合后异常组抽查 **1 条**原文确认口径即停，严禁穷举全量。
- **极简输出**：回复控制在 **≤200 字**（①题号与标准格式答案；②1~2 行原始证据文件路径/字节/记录）。


## 指挥台答题必须先读预提取文档
- 对每道 WB 题，先在本工作区执行 ` .\05_wb_read.bat "板块代码" "题号" `，例如 `.\05_wb_read.bat "mobile" "202602-MOBILE-Q04"`。读取输出中的 work/WORKBUDDY_GUIDE.md、摘要与索引节选。未预读不得开始查证。
- 读本题后优先在 work/ext 按关键词检索完整摘要、分来源清单和索引，复用已提取文件和数据库。仅在来源未覆盖、信息不足或需核验时只读查证相应原始检材，提交时写明缺口。空清单不能证明记录不存在，不混用其他场次、设备或卷。预读失败先报告，不要跳过预读。

## 美亚杯面板答题回写
- 在本工作区为本地指挥台完成题目后，取得确凿原文证据就立即提交独立复核。使用新版 WB 提示中的本机 /api/wb_submit 接口，提交一次即可。不可直接写 results.json、伪造通过或绕过复核。
- 如果旧版面板尚未提供接口，读取本机 http://127.0.0.1:8789/api/status 中的 tag、对应 rows 的 id、mode 及 tracks[mode].resume_dir。核对当前场次、题号和任务所给目录一致。将 UTF-8 JSON 写到该题 work 下独立的 wb_题号.json，再在本工作区根目录调用 04_wb_submit.bat "JSON文件绝对路径"。字段为 tag、mode、run（resume_dir 原值）、qid（题号）、answer（标准答案）、evidence（来源及定位）、raw_evidence（证据原文）、alternatives_seen（候选排除依据）。脚本会写回并调用面板配置的独立复核模型。只在输出通过后报告通过，无法提交时报告原因。未指定面板任务或题号有歧义时不要写回。

## 当前比赛的检材范围
- 指挥台答题只查当前场次、本题绑定的检材和该场次的工作目录。不要扫描整个 E 盘，不使用 E:\旧练习隔离_20261225、往届题解或旧会话答案作为本场证据。若用户明确要求核对历史资料，按该次要求处理。
- 题号、检材或工作路径不匹配时先报告，不能从旧练习中猜测替代来源。