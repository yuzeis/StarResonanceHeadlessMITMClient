# Star Resonance Headless Client Research Report

生成时间：2026-05-25 Asia/Shanghai

## 0. 边界

本次工作只使用官方客户端正常连线后的被动抓包、dump 元数据、Lua/Proto/C# 导出和 IDA MCP 静态只读查询。

当前可交付物是一个本地离线 headless 状态机实验环境：用脱敏事件流验证登录/入世界阶段的状态转移。

## 1. 目录与主要产物

- 研究主目录：`D:\StarResonanceResearch`
- 默认 livehook 分析：`D:\StarResonanceResearch\runtime_observe\analysis_livehook_20260525-124007_gateway_named`
- 默认 RPC 映射：`D:\StarResonanceResearch\runtime_observe\rpc_method_map`
- 参考包分析：`D:\StarResonanceResearch\runtime_observe\analysis_starresonanceLogin_reference_20260525`
- 参考包 RPC 映射：`D:\StarResonanceResearch\runtime_observe\rpc_method_map_starresonanceLogin_reference_20260525`
- 默认离线事件：`D:\StarResonanceResearch\headless_lab\out`
- 参考离线事件：`D:\StarResonanceResearch\headless_lab\out_starresonanceLogin_reference_20260525`
- 离线工具：`D:\StarResonanceResearch\headless_lab\offline_headless_lab.py`
- 进度记录：`D:\StarResonanceResearch\Rec.md`

## 2. 工具链修正

已更新：

- `D:\StarResonanceResearch\runtime_observe\analyze_login_capture.py`
  - 增加服务名：`0x09d4a768 ChitChatNtf`、`0x1e0ebb49 UnionNtf`、`0x4ebfdf38 ChitChatProxy`、`0x4979f6d5 GrpcCharactorProxy`。
  - 保留 `service_body_u32_3_be`、`service_body_u32_4_be` 等原始字段，避免把字段名直接当结论。

- `D:\StarResonanceResearch\runtime_observe\build_rpc_method_map.py`
  - 增加通用 proxy Lua 常量提取。
  - 增加通用 service NTF Lua 常量提取。
  - 增加 IDA/C# 静态 dispatch 映射：`AceSdkNtf`、`WorldLoginNtf`。
  - 修正 `ChitChatProxy`、`GrpcCharactorProxy`：这两个服务中 `service_body_u32_3_be` 是 sequence/call-id-like 字段，真实 Lua 方法号优先使用 `service_body_u32_4_be`。

- `D:\StarResonanceResearch\headless_lab\offline_headless_lab.py`
  - 不再把 `not-method/sequence-like` 归为真正 unresolved。
  - 离线 JSONL 仍只输出长度、短 hash、方法名、protobuf 前缀摘要和相对时间差。

## 3. 抓包流概况

### 3.1 默认 livehook 流

证据文件：

- `D:\StarResonanceResearch\runtime_observe\analysis_livehook_20260525-124007_gateway_named\summary.md`
- `D:\StarResonanceResearch\runtime_observe\analysis_livehook_20260525-124007_gateway_named\service_id_observations.csv`

流：

- gateway/control：`192.168.0.100:60322 -> 153.37.103.47:5003`
- world：`192.168.0.100:60379 -> 153.37.103.47:10381`

离线事件统计：

- 总事件：`2204`
- `0x63335342 SyncNearDeltaInfo`: `2012`
- `0x09d4a768 NotifyNewestChitChatMsgs`: `76`
- `0x0626ad66 ReqServerTime`: `38`
- `0x63335342 SyncServerTime`: `38`
- `0x63335342 SyncNearEntities`: `20`
- `0x63335342 SyncContainerDirtyData`: `3`
- `0x1e0ebb49 NotifyMemberOnline`: `1`
- `0x00113857 not-method/sequence-like`: `16`

结论：默认 livehook 流当前没有真正 unresolved 方法；`0x00113857` 是递增 sequence/call-id-like 边界字段，不作为业务方法号。

### 3.2 `StarresonanceLogin.pcapng` 参考流

证据文件：

- `D:\StarResonanceResearch\StarresonanceLogin.pcapng`
- `D:\StarResonanceResearch\runtime_observe\analysis_starresonanceLogin_reference_20260525\summary.md`
- `D:\StarResonanceResearch\runtime_observe\rpc_method_map_starresonanceLogin_reference_20260525\observed_u32_3_candidates.csv`

流：

- gateway/control：`192.168.0.100:23784 -> 153.37.103.47:5003`
- world：`192.168.0.100:23839 -> 153.37.103.47:10203`

离线事件统计：

- 总事件：`516`
- 真正 unresolved：`4`
- `0x00113857 not-method/sequence-like`: `7`
- `0x63335342 SyncNearDeltaInfo`: `331`
- `0x63335342 SyncToMeDeltaInfo`: `43`
- `0x09d4a768 NotifyNewestChitChatMsgs`: `8`
- `0x0626ad66 ReqServerTime`: `8`
- `0x63335342 SyncServerTime`: `6`
- `0x63335342 SyncNearEntities`: `4`

## 4. 包结构结论

当前解析模型：

- 外层：`u32be length + u16be type`
- `type 5/6`：包含 `outer_seq u32be`，内部再分 service frame。
- service body 前缀至少包含：
  - `service_id`
  - 多个 `u32be` 控制字段
  - 对 World/WorldNtf，大多数情况下 `service_body_u32_3_be` 是 dispatch 字段。
  - 对 `ChitChatProxy` / `GrpcCharactorProxy`，`service_body_u32_3_be` 是 sequence/call-id-like，`service_body_u32_4_be` 才匹配 Lua 方法号。
  - 对 `0x00113857`，`service_body_u32_3_be` 严格递增，判定为 not-method/sequence-like。

## 5. 已确认服务与方法

### 5.1 World / WorldNtf

| service | field | method | evidence |
|---|---:|---|---|
| `0x0626ad66` | `0x00000005` | `ReqServerTime` | C# `IWorldProxy` + payload field 1 varint client time |
| `0x63335342` | `0x00000006` | `SyncNearEntities` | IDA `WorldNtfStub::OnCallStub 0x1858E7200`, target `0x1858E89AD`, slot `6`, publisher `0x48` |
| `0x63335342` | `0x00000016` | `SyncContainerDirtyData` | IDA target `0x1858E9B33`, slot `19`, publisher `0xB0` |
| `0x63335342` | `0x0000002b` | `SyncServerTime` | IDA target `0x1858EA476`, slot `26`, publisher `0xE8` |
| `0x63335342` | `0x0000002d` | `SyncNearDeltaInfo` | IDA target `0x1858EA608`, slot `27`, publisher `0xF0` |
| `0x63335342` | `0x0000002e` | `SyncToMeDeltaInfo` | IDA dispatch CSV maps wire `46` to target `0x1858EA793`, slot `28`, publisher `0xF8` |

IDA evidence files:

- `D:\StarResonanceResearch\runtime_observe\rpc_method_map\world_ntf_ida_dispatch_cases.csv`
- `D:\StarResonanceResearch\runtime_observe\rpc_method_map\world_ntf_ida_dispatch_findings.md`

### 5.2 Gateway / Login 相关

| service | dispatch field | method | evidence |
|---|---:|---|---|
| `0x09d4a768` | `u32_3=1` | `NotifyNewestChitChatMsgs` | Lua `zservice\chit_chat_ntf_gen.luac`, proto `serv_chit_chat_ntf.proto` |
| `0x1e0ebb49` | `u32_3=15` | `NotifyMemberOnline` | Lua `zservice\union_ntf_gen.luac` |
| `0x04a84519` | `u32_3=3` | `NotifyEnterWorld` | IDA `WorldLoginNtfStub::GetMethodName 0x1858E4430` + `OnCallStub 0x1858E47E0`; C# `IWorldLoginNtfStub` slot 2 |
| `0x49de34f5` | `u32_3=1` | `NotifyAntiData` | IDA `AceSdkNtfStub::GetMethodName 0x1858E24E0` + `OnCallStub 0x1858E2790`; C# `IAceSdkNtfStub` slot 1 |
| `0x49de34f5` | `u32_3=2` | `NotifyLoginAntiData` | Lua `zservice\ace_sdk_ntf_gen.luac`; note C#/IDA 与 Lua 命名存在差异 |
| `0x56a39ca5` | `u32_3=17` | `NotifyHomeLandPlayerTaskInfoUpdate` | Lua `zservice\grpc_community_ntf_gen.luac`, proto `serv_grpc_community_ntf.proto` |

### 5.3 Proxy 中 `u32_4` 方法号

`0x4ebfdf38 ChitChatProxy` 和 `0x4979f6d5 GrpcCharactorProxy` 的 `u32_3` 在参考流中表现为递增调用号；方法号以 `service_body_u32_4_be` 命中 Lua 常量。

已确认示例：

| service | u32_3 | u32_4 | method |
|---|---:|---:|---|
| `0x4979f6d5` | `0x00000001` | `0x00000001` | `Login` |
| `0x4979f6d5` | `0x00000004` | `0x00000003` | `SelectChar` |
| `0x4979f6d5` | `0x00000006` | `0x0000001e` | `GetFacePushList` |
| `0x4979f6d5` | `0x0000000c` | `0x0000001e` | `GetFacePushList` |
| `0x4ebfdf38` | `0x0000000b` | `0x00000009` | `PrivateChatBlockList` |
| `0x4ebfdf38` | `0x0000000d` | `0x00000003` | `GetPrivateChatTargets` |
| `0x4ebfdf38` | `0x0000000e` | `0x0000000b` | `GetWorldChatChannelId` |
| `0x4ebfdf38` | `0x00000010-14` | `0x00000002` | `GetChipChatRecords` |
| `0x4ebfdf38` | `0x00000015` | `0x0000000c` | `QueryChatMute` |

## 6. 本地 headless lab

构建默认脱敏事件：

```powershell
python D:\StarResonanceResearch\headless_lab\offline_headless_lab.py build
```

启动本地 mock stream：

```powershell
python D:\StarResonanceResearch\headless_lab\offline_headless_lab.py serve --host 127.0.0.1 --port 19080
```

运行本地状态机客户端：

```powershell
python D:\StarResonanceResearch\headless_lab\offline_headless_lab.py client --host 127.0.0.1 --port 19080 --max-events 300
```

参考包版本：

```powershell
python D:\StarResonanceResearch\headless_lab\offline_headless_lab.py build --analysis D:\StarResonanceResearch\runtime_observe\analysis_starresonanceLogin_reference_20260525 --rpc-map D:\StarResonanceResearch\runtime_observe\rpc_method_map_starresonanceLogin_reference_20260525 --out D:\StarResonanceResearch\headless_lab\out_starresonanceLogin_reference_20260525
```

## 7. 状态机验证

默认 livehook 流：

```text
0: DISCONNECTED -> GATEWAY_CONTROL_OBSERVED via not-method/sequence-like
93: GATEWAY_CONTROL_OBSERVED -> WORLD_CONNECTED via ReqServerTime
93: WORLD_CONNECTED -> TIME_SYNCING via ReqServerTime
131: TIME_SYNCING -> AOI_SYNCING via SyncNearDeltaInfo
135: AOI_SYNCING -> ACTIVE_WORLD via SyncNearDeltaInfo
```

参考 `StarresonanceLogin.pcapng` 流：

```text
1: DISCONNECTED -> GATEWAY_CONTROL_OBSERVED via not-method/sequence-like
38: GATEWAY_CONTROL_OBSERVED -> WORLD_CONNECTED via ChangeCharFunctionState
43: WORLD_CONNECTED -> TIME_SYNCING via ReqServerTime
133: TIME_SYNCING -> AOI_SYNCING via SyncNearDeltaInfo
137: AOI_SYNCING -> ACTIVE_WORLD via SyncNearDeltaInfo
```

验证日志：

- `D:\StarResonanceResearch\headless_lab\out\mock_client_default_final3.log`
- `D:\StarResonanceResearch\headless_lab\out_starresonanceLogin_reference_20260525\mock_client_reference_final3.log`

## 8. 当前剩余缺口

默认 livehook 流：

- 无真正 unresolved。
- `0x00113857` 仍作为 `not-method/sequence-like` 保留，不参与方法映射。

参考流真正 unresolved 仅 4 条：

| service | field | count | current status |
|---|---:|---:|---|
| `0x0626ad66 WorldProxy` | `u32_3=0x00003003` | 1 | 无 Lua/C#/IDA 精确候选 |
| `0x0626ad66 WorldProxy` | `u32_3=0x00006012` | 1 | 无 Lua/C#/IDA 精确候选；[speculation] 只可做邻近 proto 参考 |
| `0x0626ad66 WorldProxy` | `u32_3=0x00020005` | 1 | 无 Lua/C#/IDA 精确候选 |
| `0x4979f6d5 GrpcCharactorProxy` | `u32_4=0x00000015` | 1 | `u32_3` 为调用号；`u32_4` 无当前 Lua/C# 候选 |

建议下一步只做静态/离线工作：

- 用 IDA MCP 定点恢复 `WorldProxy` 的 native dispatch / high-id mapping。
- 为 `GrpcCharactorProxy u32_4=0x15` 查找是否存在未导出的 Lua/Proto/C# 方法。
- 继续用官方客户端正常登录产生被动 pcap，和当前 CSV 做差分。

## 9. IDA 可导入枚举草案

```c
enum ZServiceId : unsigned int {
    ZSID_AntiCheatingReporter = 0x00113857,
    ZSID_WorldLoginNtf        = 0x04A84519,
    ZSID_WorldProxy           = 0x0626AD66,
    ZSID_ChitChatNtf          = 0x09D4A768,
    ZSID_UnionNtf             = 0x1E0EBB49,
    ZSID_ChitChatProxy        = 0x4EBFDF38,
    ZSID_GrpcCharactorProxy   = 0x4979F6D5,
    ZSID_AceSdkNtf            = 0x49DE34F5,
    ZSID_GrpcCommunityNtf     = 0x56A39CA5,
    ZSID_WorldNtf             = 0x63335342
};

enum WorldNtfWireCase : unsigned int {
    WNtf_SyncNearEntities        = 0x00000006,
    WNtf_SyncContainerDirtyData  = 0x00000016,
    WNtf_SyncServerTime          = 0x0000002B,
    WNtf_SyncNearDeltaInfo       = 0x0000002D,
    WNtf_SyncToMeDeltaInfo       = 0x0000002E
};

enum GatewayObservedCase : unsigned int {
    GW_ChitChatNtf_NotifyNewestChitChatMsgs       = 0x00000001,
    GW_UnionNtf_NotifyMemberOnline                = 0x0000000F,
    GW_WorldLoginNtf_NotifyEnterWorld             = 0x00000003,
    GW_AceSdkNtf_NotifyAntiData                   = 0x00000001,
    GW_GrpcCommunityNtf_NotifyHomeLandTaskUpdate  = 0x00000011
};
```

## 10. 结论

当前已经能用两组真实官方客户端被动流量，在本地脱敏 mock 环境中稳定复现到 `ACTIVE_WORLD`。这证明登录到世界服后的关键状态边界、时间同步、AOI 初始化和主要通知流已经足够用于离线 headless 状态机实验。
