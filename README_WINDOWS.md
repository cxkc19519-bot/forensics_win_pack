# 🛡️ Windows 队友 10 分钟上手手册（连队长 Mac 6 路离线大模型）

本轻量包让你在 **Windows 电脑** 上继续使用自己熟悉的取证软件（火眼/弘连/FTK/Wireshark/DIE 等），同时借助 **WorkBuddy + 队长 Mac 局域网 6 路大模型 + 本团队沉淀的专用离线脚本** 快速破题。

---

## 一、赛前联网准备（只需做 1 次，约 5 分钟）
1. 将整个 `forensics_win_pack` 文件夹拷到本机（建议放 `D:\forensics_win_pack`，路径不要太深）。
2. 双击运行 **`01_install_env.bat`**（自动创建 `.venv` 并装好 `phone`、`msoffcrypto`、`pefile`、`scapy`、`pycryptodome`、`rapidocr-onnxruntime` 等全部离线库）。
   - 建议同时安装并加入 PATH：**Wireshark (`tshark`)**、**7-Zip (`7z`)**、**UPX (`upx`)**（可选，装了效果更强）。
3. 安装 **Windows 版 WorkBuddy**，并在 WorkBuddy 设置中：
   - **关闭不必要的外部 MCP 与连接器**（大幅省上下文、防压缩卡顿）；
   - **关闭“提示词增强”**（省一路模型调用）；
   - 添加自定义模型（OpenAI 兼容）：
     - **名称 / Model**：`fast`
     - **Base URL**：`http://<队长Mac局域网IP>:8080/v1`（考场连同一局域网后填入队长给的 IP）
     - **API Key**：`local`（无鉴权，随便填）
     - **上下文上限 (`maxInputTokens`)**：`196608`，**最大输出 (`maxOutputTokens`)**：`8192`

---

## 二、考场局域网联调（1 分钟）
1. 连上考场同一局域网（或队内交换机/热点）。
2. 双击 **`02_test_mac_llm.bat`**，输入队长 Mac IP，看到 `{"status":"ok"}` 且返回 `OK` 即联通。
3. 在 WorkBuddy 里 **“打开文件夹” → 选择 `D:\forensics_win_pack`**。
   - 打开该目录后，WorkBuddy 会自动注入 `.workbuddy\memory\MEMORY.md`，自动掌握所有铁律、离线库和专用脚本用法，**无需重复交代背景**！

---

## 三、考场高效用法（配合 Windows 取证软件）
- **并发礼仪**：队长 Mac 一共 **6 路并发**（3 人共享），每位队友同时最多开 **1～2 个** WorkBuddy 窗口，避免互相排队。
- **直接调用内置王牌脚本（或让 WorkBuddy 自动调）**：
  - 批量倾斜/中文截图 OCR：`.venv\Scripts\python.exe scripts\common\win_ocr.py --input <图片目录>`
  - 可执行样本查壳 + 魔改 UPX 自动静态脱壳：`.venv\Scripts\python.exe scripts\common\bin_triage.py --input <exe或elf>`
  - Cobalt Strike 流量/Stager 解码：`.venv\Scripts\python.exe scripts\common\cs_beacon_parse.py --input <http_objects目录或文件>`
  - 流量包一键预分析：`.venv\Scripts\python.exe scripts\common\pcap_summary.py --input <xxx.pcapng> --out work\ext`
- **推荐单题提问模板（直接粘贴给 WorkBuddy）**：
  ```text
  帮我分析这道取证题：
  题目：<粘贴完整题干与格式要求>
  检材/已导出文件路径：<如 D:\检材\xxx 或 D:\导出目录>
  要求：只读原件、严禁运行样本、严禁访问外网；优先使用工作区 scripts\common\ 专用脚本和 .venv\Scripts\python.exe；找到 1 条直接原始证据立刻定案，200字内给出标准格式答案和原始证据。
  ```
- **止损原则**：如果某题在 WorkBuddy 里跑超过 **6～8 分钟**还没出明确线索，直接点停止换下一题，或把题号报给队长在 Mac 指挥台上点「⚡ 单题救急」联合攻关。


---

## 四、进阶：一键启动 Windows 版全自动刷题指挥台（可选）
如果想和队长一样**点按钮自动 5m 快扫一整套题 + 看绿黄红看板 + 一键导出答案**：
1. 双击 **`03_start_panel.bat`**，输入队长 Mac 局域网 IP（自动打开 `http://127.0.0.1:8788`，顶部实时显示队长 Mac 的 `X / 6 路占用`）；
2. 点右上角 **「➕ 新建比赛向导」** → 填本机检材目录扫描 + 浏览器粘贴自己负责的板块题目 → 点建档；
3. 点 **「▶ 5m快扫」** 自动刷题（后台自动调用 `offline_agent/agent.py` + `review.py` 质检），剩余红/黄题再点 **`📋 WB`** 丢给 WorkBuddy 攻坚或点 **`✏️`** 手动录入；
4. 交卷前点 **「📤 一键导出答案」** 自动汇总到桌面。

### 计算机检材的已知凭证与证据复用

在面板板块区展开「本次计算机任务的已知凭证」，按需填写 Windows 登录口令或已知的 VeraCrypt 容器口令，再启动计算机板块或单题任务。Windows 用户名可留空，程序只在当前镜像 SAM 中找到唯一匹配账户时才自动使用该登录口令。凭证输入适用于明确绑定一份镜像的任务。CLI 使用 `--credentials-stdin` 时从 UTF-8 JSON 标准输入读取 `windows_user`、`windows_password` 或 `volume_password`。

流程先核验账户、受保护剪贴板或容器卷头，再只读访问卷内文件及回收站。`work/verified_evidence.json` 保存源镜像标识、PowerShell 历史统计、容器来源、文件路径与可核验哈希，复用时核对镜像标识。登录口令仅在本机进程间传递。题目要求输出的已验证容器口令在审核后由本机写入答题结果。
