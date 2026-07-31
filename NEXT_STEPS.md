# Star Resonance Headless MITM — 当前状态与任务指南

> 最后更新: 2026-05-25

## 架构概览

```
┌─ 路径 A: MITM 复用会话 (已实现) ────────────────────────┐
│                                                          │
│  Star.exe ──(WinDivert)──→ MITM(18195) ──→ Game Server  │
│                                          ↑               │
│  HeadlessClient ──WebSocket──→ MITM WebUI(18196)        │
│       send inject commands to active session            │
│                                                          │
└──────────────────────────────────────────────────────────┘

┌─ 路径 B: Token 捕获 + 独立 Headless (已实现) ───────────┐
│                                                          │
│  Star.exe ──(WinDivert)──→ MITM Server                  │
│       ↓ token_capture.py 监听 WebSocket                 │
│  [token 自动保存到 AccountKeyTest.txt]                  │
│                                                          │
│  HeadlessClient ──→ GatewaySessionV2 ──→ Game Server    │
│       (使用捕获的 token 独立登录)                       │
│                                                          │
└──────────────────────────────────────────────────────────┘
```

## 新增文件

| 文件 | 用途 |
|---|---|
| `zrpc_codec.py` | 正确的 ZRpc 协议编解码 (基于 IDA GameAssembly.dll 逆向) |
| `gateway_session_v2.py` | Gateway 会话处理器 (正确协议) |
| `mitm_bridge.py` | MITM Server WebSocket 注入桥梁 |
| `headless_client_v2.py` | Headless 游戏操作客户端 (含 REPL) |
| `token_capture.py` | 从 MITM 流量捕获新鲜登录凭据 |

## 协议修正

SRHeadlessMITM 的旧 `frame_codec.py` 基于 pcap 推测存在多处偏差。`zrpc_codec.py` 基于 MITM Server (IDA 逆向) 的正确协议：

| 帧类型 | 旧解释 (frame_codec) | 正确含义 (zrpc_codec) |
|---|---|---|
| 1 | Gateway | **MSG_REQUEST** |
| 2 | ServerCtl2 | **MSG_NOTIFY** |
| 3 | ServerCtl3 | **MSG_RESPONSE** |
| 4 | Keepalive | **MSG_ECHO** |
| 5 | World C2S | **MSG_FRAMEUP** |
| 6 | World S2C | **MSG_FRAMEDOWN** |
| 0x8000 | (未处理) | **COMPRESS_FLAG** (zstd) |

## 环境安装

```powershell
# Python 依赖
pip install zstandard aiohttp websocket-client

# MITM Server (独立项目)
cd ..\StarResonanceMITMServer_Ver1.2_Tiefpunkt
pip install aiohttp psutil zstandard
pip install pydivert   # WinDivert 重定向 (需管理员)
```

## 当前状态

### ✅ 已完成
- ✅ ZRpc 协议修正 (9种消息类型 + 压缩标志)
- ✅ Gateway 会话处理器 V2 (正确协议)
- ✅ MITM Bridge — WebSocket 注入桥梁
- ✅ Headless Client V2 — 游戏操作 REPL (30+ 方法)
- ✅ Token Capture — 自动提取新鲜凭据
- ✅ MITM Server (独立项目) — 功能齐全
  - WinDivert 透明代理
  - 完整 ZRpc 解析 + protobuf 解码
  - Web UI + WebSocket API
  - 604 个 WorldProxy 方法映射
  - 12 个服务 ID 确认

### ❌ 待完成
- ❌ World 服务器直连 (无 MITM 依赖)
- ❌ Frida 运行时 token 提取
- ❌ 端到端集成测试 (MITM Server + Star.exe + HeadlessClient)

## 后续任务

### 优先级 1: World 直连 (需 Gateway zstd 帧消费)
文件: `gateway_session_v2.py`, `replay_full.py`
问题: Gateway 的 zstd 压缩帧需要被客户端解压并处理，服务端才激活 World session。
MITM Server 已处理 zstd 解压，但独立 Headless 仍需实现。
方向:
1. 在 `gateway_session_v2.py` 中完善 zstd 帧处理
2. 验证 `replay_full.py` 的帧消费逻辑
3. 观察 pcap 中客户端在收到 zstd 帧后的 ACK 行为

### 优先级 2: Frida Token 提取 (完全无客户端方案)
文件: `runtime_observe/star_login_rpc_observer.js`
问题: 仍需 Star.exe 运行一次以获取 token。
方向:
1. Hook ZGame_LoginRequestWrap 获取实时 token
2. 或从进程内存提取 SDK token
3. 成功后 Token Capture 可转为 Frida 方案

### 优先级 3: 端到端集成测试
1. 启动 MITM Server (`run.bat`)
2. 启动 Star.exe 登录
3. 运行 `token_capture.py` 保存凭据
4. 运行 `headless_client_v2.py` 测试游戏操作
5. 用捕获的 token 测试 `gateway_session_v2.py` 独立登录

## 使用指南

### 路径 A: MITM 复用模式

```powershell
# 终端1: 启动 MITM Server
cd ..\StarResonanceMITMServer_Ver1.2_Tiefpunkt
run.bat

# 启动 Star.exe 并登录

# 终端2: 运行 Headless Client
cd SRHeadlessMITM
python headless_client_v2.py
# SR> move 100 200 0
# SR> skill 0x3001
# SR> chat 1 "Hello World"
```

### 路径 B: Token 捕获 + 独立登录

```powershell
# 终端1: 启动 MITM Server
cd ..\StarResonanceMITMServer_Ver1.2_Tiefpunkt
run.bat

# 终端2: 启动 Token Capture
cd SRHeadlessMITM
python token_capture.py

# 启动 Star.exe 并登录 → Token 自动保存

# 终端3: 使用捕获的 token 独立登录
python gateway_session_v2.py
```

## 真实服务器信息
- Gateway: 153.37.103.47:5003
- World: gamesvr-online.panda.tencent-cloud.com (端口每次不同: 10191-10203)
- 协议: TCP 长连接, zstd 压缩, protobuf 编码
