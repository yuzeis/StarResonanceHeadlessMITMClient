# Star Resonance Network Protocol — Academic Analysis Report

Date: 2026-05-25 (Asia/Shanghai)
Scope: Passive protocol observation only. No active client construction, no live-server replay, no anti-cheat circumvention. Material below describes observed wire structure for the purpose of responsible disclosure and protocol documentation.

---

## 0. Scope and Method

This report documents the network protocol used by the official Star Resonance client, as derived from:

1. Passive `pcapng` capture of the official client during a normal login session (no injection, no Frida hook applied to the running process).
2. Static analysis of game assets: Lua bytecode (`.luac`) constants, C# IL2CPP-derived interface dumps, and proto schema names extracted from already-shipped client files.
3. Read-only disassembly queries against the publisher's native dispatch code, used to confirm wire-case → method mappings.

Out of scope:

- Active connection to the official servers from a non-official client.
- Replay of recorded traffic against the live service.
- Construction or distribution of game automation, bot, or anti-cheat bypass code.
- Disclosure of IP addresses, ports, account credentials, tokens, or replayable session data.

Evidence files cited below are committed under `D:\StarResonanceResearch\` and remain locally reproducible from the same passive captures.

## 1. Capture Material

Two passive captures were used for cross-validation. Hosts/ports are deliberately omitted from this academic report; the underlying pcaps remain locally for reproducibility:

- **Stream A** ("default livehook flow"): One control connection and one world connection, observed during steady-state play. 2,204 application events after demux.
- **Stream B** ("reference login flow", `StarresonanceLogin.pcapng`): One full login sequence. 516 application events after demux.

Both streams use the same outer framing (see §2). Pcap-to-event demux is performed by `D:\StarResonanceResearch\runtime_observe\analyze_login_capture.py`.

## 2. Outer Wire Framing

The transport is plain TCP. Each TCP stream carries a sequence of length-prefixed frames:

```
+----+--------+---------------+
| 0  | u32be  | total_length  |   includes the 4-byte length field itself
+----+--------+---------------+
| 4  | u16be  | frame_type    |   observed values: {5, 6, others}
+----+--------+---------------+
| 6  | …      | frame_body    |
+----+--------+---------------+
```

For `frame_type == 5` and `frame_type == 6`, the body begins with an additional 4-byte big-endian field, observed as a monotonically increasing per-stream counter (`outer_seq`). The remainder is one or more service frames.

Each **service frame** body, in its prefix region, contains:

- `service_id` (u32be) — globally unique numeric identifier for the service.
- A short header of additional u32be control fields. The third u32be (referred to below as `service_body_u32_3_be`) is the dispatch field for most services. For two proxy services (see §5.3) it is a sequence/call-id and the fourth u32be (`service_body_u32_4_be`) is the actual method id.

This split between "dispatch-field-is-u32_3" and "dispatch-field-is-u32_4" is the only known dispatch-shape divergence in the observed corpus.

## 3. Service Identifier Catalog

The following service ids appear in the observed corpus. The mapping from `service_id` → service name is derived from one of: Lua constant tables, C# `IZService` interface IDs, or native dispatch publisher tables. Each row is cross-referenced to its evidence source.

| service_id (hex) | service name | source |
|---|---|---|
| `0x00113857` | AntiCheatingReporter | sequence-only; not a method-bearing service |
| `0x04A84519` | WorldLoginNtf | native dispatch + C# slot table |
| `0x0626AD66` | WorldProxy | C# `IWorldProxy` |
| `0x09D4A768` | ChitChatNtf | Lua `chit_chat_ntf_gen.luac` |
| `0x1E0EBB49` | UnionNtf | Lua `union_ntf_gen.luac` |
| `0x49DE34F5` | AceSdkNtf | Lua `ace_sdk_ntf_gen.luac`; C# `IAceSdkNtfStub` |
| `0x4979F6D5` | GrpcCharactorProxy | Lua `grpc_charactor_proxy.luac` |
| `0x4EBFDF38` | ChitChatProxy | Lua `chit_chat_proxy.luac` |
| `0x56A39CA5` | GrpcCommunityNtf | Lua `grpc_community_ntf_gen.luac` |
| `0x63335342` | WorldNtf | native `WorldNtfStub::OnCallStub` dispatch |

## 4. Method Dispatch Tables

### 4.1 WorldNtf (`0x63335342`)

WorldNtf is a server→client notification fan-out. Its dispatch is implemented by a single native switch (`WorldNtfStub::OnCallStub` at `0x1858E7200`, jump at `0x1858E8231`). Each `wire_case` resolves to a target address, a stub slot, and a publisher offset.

Important: `wire_case` is **not** in general equal to the `IWorldNtfStub` C# slot number. The authoritative mapping is the native switch — Lua/proto/C# order alone is insufficient.

Observed wire cases in the captured corpus (cross-referenced to `runtime_observe\rpc_method_map\world_ntf_ida_dispatch_cases.csv`):

| wire_case | method | stub_slot | publisher_offset | target | evidence |
|---:|---|---:|---|---|---|
| `0x06` | `SyncNearEntities` | 6 | `0x48` | `0x1858E89AD` | `world_ntf_ida_dispatch_cases.csv:7` |
| `0x16` | `SyncContainerDirtyData` | 19 | `0xB0` | `0x1858E9B33` | `world_ntf_ida_dispatch_cases.csv:23` |
| `0x2B` | `SyncServerTime` | 26 | `0xE8` | `0x1858EA476` | `world_ntf_ida_dispatch_cases.csv:44` |
| `0x2D` | `SyncNearDeltaInfo` | 27 | `0xF0` | `0x1858EA608` | `world_ntf_ida_dispatch_cases.csv:46` |
| `0x2E` | `SyncToMeDeltaInfo` | 28 | `0xF8` | `0x1858EA793` | `world_ntf_ida_dispatch_cases.csv:47` |

The complete extracted table contains 73 wire cases; 37 have a fully resolved method name from the native switch.

### 4.2 Gateway Notification Services

These are server→client notifications that flow over the gateway/control connection. Their dispatch uses `service_body_u32_3_be`.

| service | u32_3 | method | evidence |
|---|---:|---|---|
| `0x04A84519` WorldLoginNtf | `3` | `NotifyEnterWorld` | native `WorldLoginNtfStub::GetMethodName 0x1858E4430`; C# `IWorldLoginNtfStub` slot 2 |
| `0x49DE34F5` AceSdkNtf | `1` | `NotifyAntiData` | native `AceSdkNtfStub::GetMethodName 0x1858E24E0`; C# `IAceSdkNtfStub` slot 1 |
| `0x49DE34F5` AceSdkNtf | `2` | `NotifyLoginAntiData` | Lua `ace_sdk_ntf_gen.luac`; `lua_method_constants.csv:2` |
| `0x09D4A768` ChitChatNtf | `1` | `NotifyNewestChitChatMsgs` | Lua `chit_chat_ntf_gen.luac` |
| `0x1E0EBB49` UnionNtf | `15` | `NotifyMemberOnline` | Lua `union_ntf_gen.luac` |
| `0x56A39CA5` GrpcCommunityNtf | `17` | `NotifyHomeLandPlayerTaskInfoUpdate` | Lua `grpc_community_ntf_gen.luac` |

`[speculation]` AceSdkNtf has a naming divergence between Lua and C#/IDA artifacts for slots 1 and 2; both names are retained pending further static evidence.

### 4.3 Proxy Services (dispatch on `u32_4`)

For `ChitChatProxy` and `GrpcCharactorProxy`, the third u32be field is observed to monotonically increment per session and per call; it is treated here as a sequence/call-id. The fourth u32be field matches the Lua-declared method id.

| service | u32_4 | method | evidence |
|---|---:|---|---|
| `0x4979F6D5` GrpcCharactorProxy | `0x01` | `Login` | `lua_method_constants.csv:24` |
| `0x4979F6D5` GrpcCharactorProxy | `0x03` | `SelectChar` | `lua_method_constants.csv:26` |
| `0x4979F6D5` GrpcCharactorProxy | `0x1E` | `GetFacePushList` | `lua_method_constants.csv:39` |
| `0x4EBFDF38` ChitChatProxy | `0x02` | `GetChipChatRecords` | `lua_method_constants.csv:4` |
| `0x4EBFDF38` ChitChatProxy | `0x03` | `GetPrivateChatTargets` | `lua_method_constants.csv:5` |
| `0x4EBFDF38` ChitChatProxy | `0x09` | `PrivateChatBlockList` | `lua_method_constants.csv:11` |
| `0x4EBFDF38` ChitChatProxy | `0x0B` | `GetWorldChatChannelId` | `lua_method_constants.csv:13` |
| `0x4EBFDF38` ChitChatProxy | `0x0C` | `QueryChatMute` | `lua_method_constants.csv:14` |

### 4.4 WorldProxy (`0x0626AD66`)

WorldProxy is a client→server RPC service. Its method-id space is dense for `u32_3 ∈ [0x01, 0x51]` and maps directly to the slot order of the C# `IWorldProxy` interface; mappings beyond that range exist in the observed traffic but have no fully matching slot/method evidence in the current static corpus (see §6).

A single payload-level confirmation: `u32_3 = 0x05` carries protobuf field-1 varint with values consistent with `clientMilliseconds`, deltas ≈ 5,000 ms, matching the `IWorldProxy::ReqServerTime` C# slot.

## 5. Observed State Machine

Two captures were each replayed against a local offline state-machine harness. Transitions are reported from the application-event index at which each transition was first satisfied.

**Reference flow (full login)** — `headless_lab\out\mock_client_default_final3.log:1-5`:

```
0   DISCONNECTED              -> GATEWAY_CONTROL_OBSERVED   via not-method/sequence-like
38  GATEWAY_CONTROL_OBSERVED  -> WORLD_CONNECTED            via ChangeCharFunctionState
43  WORLD_CONNECTED           -> TIME_SYNCING               via ReqServerTime
133 TIME_SYNCING              -> AOI_SYNCING                via SyncNearDeltaInfo
137 AOI_SYNCING               -> ACTIVE_WORLD               via SyncNearDeltaInfo
```

**Steady-state flow (post-login observation)** — `headless_lab\out_starresonanceLogin_reference_20260525\mock_client_reference_final3.log:1-5`:

```
0   DISCONNECTED              -> GATEWAY_CONTROL_OBSERVED   via not-method/sequence-like
93  GATEWAY_CONTROL_OBSERVED  -> WORLD_CONNECTED            via ReqServerTime
93  WORLD_CONNECTED           -> TIME_SYNCING               via ReqServerTime
131 TIME_SYNCING              -> AOI_SYNCING                via SyncNearDeltaInfo
135 AOI_SYNCING               -> ACTIVE_WORLD               via SyncNearDeltaInfo
```

Notes:

- The first observed application event in each stream is `0x00113857` `AntiCheatingReporter` with a monotonically increasing `u32_3`. It is **not** a method id; it satisfies the `not-method/sequence-like` predicate and is used here only as a "control channel observed" signal.
- The full-login flow shows a distinct `ChangeCharFunctionState` boundary that does not appear in steady-state flow.
- The `WORLD_CONNECTED → TIME_SYNCING` transition is co-indexed with `WORLD_CONNECTED` in steady-state because the first observed event on the world connection is already `ReqServerTime`.

A note on label semantics: the harness uses `default_*` / `reference_*` filenames that derive from capture ordering, not from which stream represents login vs. steady-state. The transitions above are matched to the actual log contents.

## 6. Remaining Static Gaps

After exhausting the present static artifacts, the following entries remain without an authoritative method-name mapping:

| service | dispatch field | value | observed count | status |
|---|---|---:|---:|---|
| `0x0626AD66` WorldProxy | `u32_3` | `0x00003003` | 1 | no candidate in current static artifacts |
| `0x0626AD66` WorldProxy | `u32_3` | `0x00006012` | 1 | no candidate in current static artifacts |
| `0x0626AD66` WorldProxy | `u32_3` | `0x00020005` | 1 | no candidate in current static artifacts |
| `0x4979F6D5` GrpcCharactorProxy | `u32_4` | `0x00000015` | 1 | no Lua/C# candidate; `u32_3 = 0x05` is the per-session call id |

Evidence: `runtime_observe\rpc_method_map_starresonanceLogin_reference_20260525\observed_u32_3_candidates.csv:91,92,94,100`.

The three WorldProxy values have a distinctive shape — high bytes set in what would otherwise be a slot index — which suggests they are not direct slot indices but composite ids (e.g. category × subcategory). This is `[speculation]` pending native-side confirmation.

## 7. Findings Summary

1. The wire framing is a simple length-prefixed envelope over plain TCP; no application-level encryption is observed on the gateway/control or world ports.
2. Service dispatch is uniform on `service_id`, but the per-service "method id" field is not uniform: two observed proxy services dispatch on the fourth u32 of the service body, not the third.
3. The notification namespace (`*Ntf` services) is reconstructable end-to-end from a combination of Lua constants and native publisher tables.
4. The C# `IWorldProxy` slot order is consistent with `u32_3` values in the dense range, providing a high-confidence mapping for the standard request namespace.
5. A small residual (4 of 516 events in the reference capture) cannot be resolved without further static evidence; none of those four are required for any observed state transition.

## 8. Responsible Disclosure Notes

The findings above are limited to **wire structure and dispatch metadata**. The following categories are intentionally absent from this report and should remain absent from any public copy:

- Server hostnames, IP addresses, and port numbers.
- Account identifiers, character identifiers, tokens, cookies, or any per-session secrets.
- Any code that would construct, sign, or transmit a packet to a non-local endpoint.
- The contents (parsed or otherwise) of `AceSdkNtf` / `NotifyAntiData` / `NotifyLoginAntiData` payloads. These are anti-cheat surface and are excluded from analysis.

If this analysis is shared with the vendor or published in a research venue, the recommended scope is: framing description, service id catalog, and the state-machine outline. The dispatch tables and method-id maps in §4 should be redacted or coarsened (e.g. counts only) for public release, since at least the WorldProxy slot table closely mirrors the live API.

## 9. Reproducibility

All claims in this report are reproducible from the following local artifacts:

- Capture demux: `runtime_observe\analyze_login_capture.py`
- RPC map build: `runtime_observe\build_rpc_method_map.py`
- WorldNtf dispatch: `runtime_observe\rpc_method_map\world_ntf_ida_dispatch_cases.csv`, `world_ntf_ida_dispatch_findings.md`
- Per-stream observed candidates: `runtime_observe\rpc_method_map\observed_u32_3_candidates.csv`, `runtime_observe\rpc_method_map_starresonanceLogin_reference_20260525\observed_u32_3_candidates.csv`
- State-machine harness output: `headless_lab\out\mock_client_default_final3.log`, `headless_lab\out_starresonanceLogin_reference_20260525\mock_client_reference_final3.log`

The earlier `Headless_Client_Research_Report_20260525.md` is superseded by the present document for the academic-disclosure use case; the prior document is retained only as an internal working note.