# Star Resonance Headless MITM Client

- 当前版本：**Ver1.0**
- 许可证：**GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)**

这是一个面向协议互操作性、流量结构研究和本地状态机实验的独立研究项目。仓库包含星痕共鸣（Star Resonance）网络帧编解码、被动抓包分析、RPC 证据映射、本地 Mock Gateway/World、离线事件实验室，以及与本地 MITM WebSocket 服务协作的实验性客户端。

本项目不是官方客户端、启动器、机器人框架或反作弊绕过方案；不附带游戏程序、账号、Token、Cookie、私钥、原始抓包或可重放会话。

> [!WARNING]
> **潜在侵权与合规警告：**“星痕共鸣 / Star Resonance”、相关商标、游戏内容、协议、服务名称、接口标识、客户端资源及其他第三方材料的权利归各自权利人所有。本仓库与游戏开发商、发行商、平台方及其关联公司无隶属、授权、认可或合作关系。逆向工程、抓包、协议模拟、进程检查或连接第三方服务，可能受到当地法律、软件许可协议、用户协议及平台规则限制。仅可在你拥有或已取得明确授权的系统、账号、数据和网络环境中使用。

> [!IMPORTANT]
> AGPL-3.0-only 只许可本项目作者有权许可的代码与文档版权利益。它不授予任何第三方游戏内容、商标、专利、账号、服务器、访问控制、隐私数据或服务接口的使用权，也不免除使用者取得其他必要授权的责任。

## 项目状态

`Ver1.0` 是研究预览版，不是生产级客户端。协议字段、方法映射和状态机来自特定版本客户端及有限观测样本，后续游戏更新可能使其失效。

| 范围 | 状态 | 默认网络边界 |
|---|---|---|
| 帧、Varint、ZRpc、zstd 编解码 | 可独立复用 | 无网络 |
| 本地 Mock Gateway/World 与基础 Headless Client | 推荐的首个验证路径 | 仅 `127.0.0.1` |
| PCAP/PCAPNG 被动分析 | 可用，输入数据可能敏感 | 读取本地文件 |
| 离线事件流与状态机实验室 | 可用，需要分析 CSV | 仅本地文件或 `127.0.0.1` |
| RPC 方法证据映射 | 仓库提供 Ver1.0 快照 | 无网络 |
| 本地 MITM WebSocket Bridge | 实验性，依赖兼容的外部 MITM Server | 默认 `127.0.0.1:18196` |
| Gateway/World 直连、重放、进程内存研究 | 高风险实验代码，不属于默认快速开始 | 可能访问第三方服务或进程 |

## 架构

```mermaid
flowchart LR
    Capture["自有或获授权的 PCAP/PCAPNG"] --> Analyzer["analyze_login_capture.py"]
    Analyzer --> Csv["结构化分析 CSV"]
    Csv --> Offline["offline_headless_lab.py"]
    RpcMap["rpc_method_map/ 证据快照"] --> Offline
    Offline --> LocalEvents["脱敏 JSONL / 本地事件服务"]

    Mock["mock_server.py<br/>127.0.0.1"] <--> Client["headless_client.py"]

    Mitm["兼容的本地 MITM Server"] <--> Bridge["mitm_bridge.py"]
    Bridge <--> ClientV2["headless_client_v2.py"]
```

设计上把三类工作分开：

1. **协议原语**：负责长度前缀、消息类型、Service Frame、Varint 和 zstd。
2. **证据处理**：从被动捕获中生成结构化观测，保留“已观测”“推测”“未解析”的差异。
3. **客户端实验**：优先在 Mock 或离线事件流中验证状态机；带真实网络副作用的脚本单独标记为实验性。

## 环境要求

- Python 3.10 或更高版本；建议 Python 3.11/3.12。
- Windows 10/11：仅进程内存、WeGame、PowerShell 抓包等 Windows 专用脚本需要。
- Wireshark/Dumpcap：仅 `start_packet_capture.ps1` 需要。
- 兼容的本地 MITM Server：仅 `mitm_bridge.py`、`headless_client_v2.py`、`token_capture.py` 等桥接流程需要，未包含在本仓库。

Python 依赖：

| 包 | 用途 |
|---|---|
| `zstandard` | ZRpc/zstd 压缩帧 |
| `scapy` | PCAP/PCAPNG 读取与 TCP 流分析 |
| `websocket-client` | 本地 MITM WebSocket Bridge |

## 安装

在 PowerShell 中执行：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

只运行本地 Mock 测试时不需要第三方 Python 包。

## 安全快速开始

以下流程只监听回环地址，不连接第三方服务器。

终端 1：

```powershell
python mock_server.py
```

终端 2：

```powershell
python headless_client.py
```

默认端口：

- Mock Gateway：`127.0.0.1:19090`
- Mock World：`127.0.0.1:19091`

客户端会执行本地 Gateway 登录模拟、World 时间同步和少量测试 RPC。正常结束时进程退出码应为 `0`。

## 被动抓包分析

只分析你自行生成且有权处理的抓包：

```powershell
python analyze_login_capture.py .\captures\authorized-session.pcapng `
  --out .\analysis\authorized-session `
  --local-ip 192.168.0.100
```

主要输出包括流量摘要、帧类型统计、Service ID 观测和用于后续映射的 CSV。输出可能仍含地址、端口、Payload 前缀或其他可识别信息；公开前必须再次脱敏，不要把分析目录直接提交到 Issue 或仓库。

## 离线事件实验室

`offline_headless_lab.py` 从分析 CSV 构造脱敏事件，不读取凭据，也不会连接真实游戏服务器。

构建事件与报告：

```powershell
python offline_headless_lab.py build `
  --analysis .\analysis\authorized-session `
  --rpc-map .\rpc_method_map `
  --out .\out\authorized-session
```

在本地提供事件流：

```powershell
python offline_headless_lab.py serve `
  --analysis .\analysis\authorized-session `
  --rpc-map .\rpc_method_map `
  --out .\out\authorized-session `
  --host 127.0.0.1 `
  --port 19080
```

另一个终端运行实验客户端：

```powershell
python offline_headless_lab.py client `
  --host 127.0.0.1 `
  --port 19080 `
  --max-events 200
```

## 本地 MITM Bridge

`mitm_bridge.py` 默认连接 `ws://127.0.0.1:18196/ws`，复用兼容 MITM Server 已建立的本地会话。`headless_client_v2.py` 提供事件监听、请求封装和交互式实验入口。

```powershell
python headless_client_v2.py
```

该路径可能通过现有会话产生真实网络副作用。运行前应先审阅请求方法与 Payload，并确认目标账号、服务器和测试行为均已获得授权。项目不提供隐蔽运行、风控规避或反作弊绕过保证。

## 凭据处理

部分实验脚本会在本机处理 `openId`、Token、Area ID Token、Session Token 或平台凭据。这些值通常可用于识别账号或重放会话，应按密码同等级别保护。

- `AccountKeyTest.txt`、`tokens/`、抓包、重组二进制和常见密钥文件已被 `.gitignore` 排除。
- Ver1.0 的 Gateway 示例不再内置抓包凭据，改为读取进程环境变量。
- 不要把真实值写进 README、源码、命令历史、Issue、日志或截图。
- 怀疑泄露时，应立即撤销或刷新凭据，并检查 Git 历史，而不是只删除工作区文件。

实验性 Gateway 示例使用以下环境变量：

| 变量 | 用途 |
|---|---|
| `STAR_OPEN_ID` | 当前已授权账号的 Open ID |
| `STAR_TOKEN` | 当前有效登录 Token |
| `STAR_AREA_ID_TOKEN` | V2 登录所需区域 Token |
| `STAR_PFKEY` | V2 `payExtData` 所需平台键 |

这些变量只在当前进程环境中读取，仓库不提供真实示例值。

## 协议与证据快照

仓库同时保留两代研究实现：

- `frame_codec.py`：早期外层帧抽象，供 Mock 和基础 Headless 流程使用。
- `zrpc_codec.py`：基于后续静态分析修正的 ZRpc 请求、通知、响应、FrameUp/FrameDown 和 ACK 定义。
- `zstd_codec.py`：压缩帧辅助实现。
- `proto/`：研究过程中重建的登录相关结构定义。
- `rpc_method_map/`：Lua 常量、观测字段和 IDA 分发表证据快照。

`rpc_method_map/lua_method_constants.csv` 在 Ver1.0 中包含 604 个唯一 `WorldProxy` 方法 ID。数量不代表每个方法的请求/响应 Schema 已经确认；CSV 的 `confidence` 与其他证据字段应一并阅读。

`build_rpc_method_map.py` 可重新生成更完整的映射，但它依赖从合法持有的客户端中提取的 Lua/C#/Proto 研究输入，这些输入未随仓库分发。已提交 CSV 是 Ver1.0 的可审阅快照，而不是对当前线上版本的兼容承诺。

## 目录说明

| 路径 | 说明 |
|---|---|
| `frame_codec.py`、`zrpc_codec.py`、`zstd_codec.py` | 协议编解码原语 |
| `mock_server.py`、`headless_client.py` | 纯本地 Mock 验证 |
| `analyze_login_capture.py`、`diff_analyze.py` | 被动捕获与差分分析 |
| `offline_headless_lab.py` | 脱敏事件构建、服务与客户端实验 |
| `mitm_bridge.py`、`headless_client_v2.py` | 本地 WebSocket Bridge |
| `gateway_session*.py`、`login_proto*.py` | 实验性 Gateway/Login 实现 |
| `token_capture.py`、`star_token_extract.py`、`multi_token.py`、`injector.py` | 高敏感度的本地凭据/进程研究脚本 |
| `proto/` | 研究重建的 Proto 定义 |
| `rpc_method_map/` | RPC 方法证据快照 |
| `*_Report_*.md`、`CAPTURE_CHECKLIST.md` | 历史研究报告与操作检查表 |

## 已知限制

- 没有官方协议规范或兼容性保证。
- 没有自动处理游戏版本漂移、证书策略、反作弊策略或平台登录生命周期。
- RPC 方法名不等于完整语义确认；方法 ID、字段布局和方向仍需独立证据。
- 部分历史报告和研究脚本保留旧研究目录示例，公开仓库并不包含其引用的全部原始材料。
- `live_test.py`、`replay_full.py`、进程内存和多账号相关脚本是研究草稿，不属于默认支持路径。
- 项目没有经过安全审计，不应放置在公网监听器或生产账号旁运行。

## 潜在侵权通知

本仓库尽量只发布原创实现、事实性互操作信息和经过筛选的研究证据，但不保证所有司法辖区对协议标识、Schema、映射或逆向结果的处理一致。

若你是相关权利人，并认为仓库中的具体文件侵犯了版权、商标、专利、商业秘密或其他合法权益，请通过 GitHub Issue 提供：

1. 涉及的具体文件、行或发布资产；
2. 权利归属及代表权限说明；
3. 争议内容与请求处理方式；
4. 可用于后续沟通的联系方式。

请勿在公开 Issue 中提交账号、Token、Cookie、私钥、未公开源码或其他敏感材料。维护者会对明确通知进行核查，并在必要时更正、限制分发或移除相关内容。该流程不构成对侵权事实的预先承认。

## “AS IS” 无担保声明

本软件按 **“AS IS”（现状）** 和 **“AS AVAILABLE”（可获得状态）** 提供，在适用法律允许的最大范围内，不提供任何明示或默示保证，包括但不限于适销性、特定用途适用性、所有权、不侵权、准确性、可用性、兼容性和无错误保证。使用者自行承担运行、修改、研究、联网、账号处置、数据丢失、服务处罚及第三方索赔风险。

在适用法律允许的最大范围内，作者和贡献者不对因本软件或其使用、无法使用、修改、分发、网络部署而产生的任何直接、间接、特殊、附带、惩罚性或后果性损失承担责任。不可依法排除或限制的权利与责任不受本段影响。完整且具有约束力的免责与责任限制见 AGPL-3.0 第 15、16 条。

## 许可证

除文件另有明确标注外，本仓库中由项目作者有权许可的原创代码与文档，以 **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)** 发布。完整条款见 [`LICENSE`](LICENSE)。

AGPL 要求在分发修改版本以及通过网络向用户提供修改版本功能时，按许可证要求向相应用户提供完整的对应源代码，并保留版权与许可证通知。第三方商标、游戏内容、协议权利及其他不属于项目作者的材料不因本许可证而获得许可。

本 README 是项目说明，不是法律意见；如使用场景存在重要法律风险，请咨询有资质的专业人士。
