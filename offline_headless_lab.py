#!/usr/bin/env python3
"""
Offline headless-client research lab.

This tool does not connect to live game servers and does not replay captured
credentials. It builds a sanitized event stream from local analysis CSV files,
then can either write reports or serve those sanitized events from localhost for
client-state-machine experiments.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import socket
import struct
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Iterable


RESEARCH_ROOT = Path(r"D:\StarResonanceResearch")
DEFAULT_ANALYSIS = (
    RESEARCH_ROOT / "runtime_observe" / "analysis_livehook_20260525-124007_run"
)
DEFAULT_RPC_MAP = RESEARCH_ROOT / "runtime_observe" / "rpc_method_map"
DEFAULT_OUT = RESEARCH_ROOT / "headless_lab" / "out"

# ---------------------------------------------------------------------------
# Static method map — supplemented at runtime from CSV sources
# ---------------------------------------------------------------------------
STATIC_METHOD_MAP: dict[tuple[str, str], dict[str, str]] = {
    ("0x09d4a768", "0x00000001"): {
        "method": "NotifyNewestChitChatMsgs",
        "status": "lua-service-constant",
        "annotation": (
            "zservice\\chit_chat_ntf_gen.luac: "
            "zproto.ChitChatNtf.NotifyNewestChitChatMsgs"
        ),
    },
    ("0x1e0ebb49", "0x0000000f"): {
        "method": "NotifyMemberOnline",
        "status": "lua-service-constant",
        "annotation": (
            "zservice\\union_ntf_gen.luac: "
            "zproto.UnionNtf.NotifyMemberOnline"
        ),
    },
    # ── GrpcCharactorProxy 0x15 — resolved 2026-05-25 ──
    ("0x4979f6d5", "0x00000015"): {
        "method": "SetWorldConnectionType",
        "status": "resolved-from-dump.cs-L71802",
        "annotation": (
            "dump.cs: IGrpcCharactorProxy.SetWorldConnectionType(ConnectionType); "
            "confirmed via protobuf payload 'WorldConnectionType' + GM tool ref"
        ),
    },
}


@dataclass
class LabEvent:
    index: int
    direction: str
    service_id: str
    wire_case: str
    method: str
    status: str
    body_len: int
    body_sha256_16: str
    payload_summary: dict[str, Any]


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def parse_int(value: str, default: int = 0) -> int:
    value = (value or "").strip()
    if not value:
        return default
    try:
        return int(value, 16 if value.lower().startswith("0x") else 10)
    except ValueError:
        return default


def parse_varint(data: bytes, offset: int = 0) -> tuple[int | None, int]:
    value = 0
    shift = 0
    pos = offset
    while pos < len(data) and shift < 70:
        b = data[pos]
        value |= (b & 0x7F) << shift
        pos += 1
        if b < 0x80:
            return value, pos
        shift += 7
    return None, pos


def parse_simple_protobuf_prefix(data: bytes, max_fields: int = 16) -> list[dict[str, Any]]:
    fields: list[dict[str, Any]] = []
    pos = 0
    while pos < len(data) and len(fields) < max_fields:
        tag, pos2 = parse_varint(data, pos)
        if tag is None or tag == 0:
            break
        field_no = tag >> 3
        wire_type = tag & 7
        pos = pos2
        item: dict[str, Any] = {"field": field_no, "wire_type": wire_type}
        if wire_type == 0:
            value, pos = parse_varint(data, pos)
            item["value_present"] = value is not None
        elif wire_type == 1:
            if pos + 8 > len(data):
                item["truncated"] = True
                fields.append(item)
                break
            item["fixed64_hex"] = data[pos : pos + 8].hex()
            pos += 8
        elif wire_type == 2:
            size, pos = parse_varint(data, pos)
            if size is None:
                item["truncated"] = True
                fields.append(item)
                break
            item["len"] = size
            item["preview_sha256_16"] = hashlib.sha256(data[pos : pos + min(size, 64)]).hexdigest()[:16]
            item["preview_hex"] = data[pos : pos + min(size, 12)].hex()
            pos += min(size, max(0, len(data) - pos))
        elif wire_type == 5:
            if pos + 4 > len(data):
                item["truncated"] = True
                fields.append(item)
                break
            item["fixed32_hex"] = data[pos : pos + 4].hex()
            pos += 4
        else:
            item["unsupported_wire_type"] = True
            fields.append(item)
            break
        fields.append(item)
    return fields


def read_varint_fields(data: bytes, wanted: set[int], max_fields: int = 16) -> dict[int, int]:
    values: dict[int, int] = {}
    pos = 0
    seen = 0
    while pos < len(data) and seen < max_fields:
        seen += 1
        tag, pos2 = parse_varint(data, pos)
        if tag is None or tag == 0:
            break
        field_no = tag >> 3
        wire_type = tag & 7
        pos = pos2
        if wire_type == 0:
            value, pos = parse_varint(data, pos)
            if field_no in wanted and value is not None:
                values[field_no] = value
        elif wire_type == 1:
            pos += 8
        elif wire_type == 2:
            size, pos = parse_varint(data, pos)
            if size is None:
                break
            pos += size
        elif wire_type == 5:
            pos += 4
        else:
            break
    return values


# ---------------------------------------------------------------------------
# WorldProxy Lua method loader
# ---------------------------------------------------------------------------

def load_lua_worldproxy_methods(rpc_map_dir: Path) -> dict[tuple[str, str], dict[str, str]]:
    """Load WorldProxy methods from lua_method_constants.csv."""
    result: dict[tuple[str, str], dict[str, str]] = {}
    lua_csv = rpc_map_dir / "lua_method_constants.csv"
    if not lua_csv.exists():
        return result
    for row in read_csv(lua_csv):
        sid = (row.get("service_id_hex") or row.get("service_id") or "").lower()
        if sid != "0x0626ad66":
            continue
        mid = (row.get("method_id_hex") or "").lower()
        if not mid:
            continue
        # Ensure 8-digit zero-padded hex like "0x00003003"
        try:
            mid_int = int(mid, 16)
            mid = f"0x{mid_int:08x}"
        except ValueError:
            continue
        method_name = row.get("method_name") or ""
        confidence = row.get("confidence") or "lua-proxy-constant"
        result[(sid, mid)] = {
            "method": method_name,
            "status": confidence,
            "annotation": f"source={row.get('source','')} proto_start={row.get('proto_start_hex','')}",
        }
    return result


def load_method_map(rpc_map_dir: Path) -> dict[tuple[str, str], dict[str, str]]:
    mapping: dict[tuple[str, str], dict[str, str]] = dict(STATIC_METHOD_MAP)
    # ── Load WorldProxy Lua methods (604 entries) ──
    lua_wp = load_lua_worldproxy_methods(rpc_map_dir)
    mapping.update(lua_wp)

    observed = rpc_map_dir / "observed_u32_3_candidates.csv"
    if observed.exists():
        for row in read_csv(observed):
            service_id = (row.get("service_id") or "").lower()
            wire_case = (row.get("u32_3_hex") or "").lower()
            method = (
                row.get("ida_method_candidate")
                or row.get("csharp_candidates")
                or row.get("lua_candidates")
                or ""
            )
            status = row.get("status") or ""
            if not method and status.startswith("not-method"):
                method = status
            if "@" in method:
                method = method.split("@", 1)[0]
            mapping[(service_id, wire_case)] = {
                "method": method,
                "status": status,
                "annotation": row.get("annotation") or "",
            }
    mapping.update(STATIC_METHOD_MAP)  # static overrides file-based
    dispatch = rpc_map_dir / "world_ntf_ida_dispatch_cases.csv"
    if dispatch.exists():
        for row in read_csv(dispatch):
            method = row.get("resolved_method") or ""
            if not method:
                continue
            wire = parse_int(row.get("wire_case_hex") or row.get("wire_case") or "")
            mapping[("0x63335342", f"0x{wire:08x}")] = {
                "method": method,
                "status": row.get("status") or "ida-dispatch",
                "annotation": f"target={row.get('target')} publisher={row.get('publisher_offset')}",
            }
    return mapping


def service_body_prefix(row: dict[str, str]) -> bytes:
    head = row.get("service_body_head32") or ""
    try:
        return bytes.fromhex(head)
    except ValueError:
        return b""


def summarize_payload(method: str, service_body: bytes) -> dict[str, Any]:
    payload = service_body[16:] if len(service_body) >= 16 else b""
    fields = parse_simple_protobuf_prefix(payload)
    summary: dict[str, Any] = {"protobuf_prefix_fields": fields}
    if method == "ReqServerTime":
        values = read_varint_fields(payload, {1})
        if 1 in values:
            summary["clientMilliseconds"] = values[1]
    elif method == "SyncServerTime":
        values = read_varint_fields(payload, {1, 2})
        if 1 in values:
            summary["clientMilliseconds"] = values[1]
        if 2 in values:
            summary["serverMilliseconds"] = values[2]
    elif method == "SyncNearDeltaInfo":
        summary["delta_chunk_count_in_prefix"] = sum(
            1 for item in fields if item.get("field") == 1 and item.get("wire_type") == 2
        )
    return summary


def build_events(analysis_dir: Path, rpc_map_dir: Path) -> list[LabEvent]:
    rows = read_csv(analysis_dir / "service_id_observations.csv")
    mapping = load_method_map(rpc_map_dir)
    events: list[LabEvent] = []
    for i, row in enumerate(rows):
        service_id = (row.get("service_id") or "").lower()
        wire_case = (row.get("service_body_u32_3_be") or row.get("method_hint") or "").lower()
        if not service_id or not wire_case:
            continue
        # Look up method info; for proxy-type services where u32_3 is call-id,
        # fall back to u32_4 (the actual method id) when the primary key misses.
        u32_4 = (row.get("service_body_u32_4_be") or "").lower()
        info = mapping.get((service_id, wire_case), {})
        if (not info.get("method") or info.get("status", "").startswith("unresolved")) and u32_4:
            info_alt = mapping.get((service_id, u32_4))
            if info_alt and info_alt.get("method"):
                info = info_alt
                wire_case = u32_4  # report the method id, not the call-id
        method = info.get("method") or "unresolved"
        service_body = service_body_prefix(row)
        body_len = parse_int(row.get("service_body_len") or "0")
        digest = hashlib.sha256(service_body).hexdigest()[:16] if service_body else ""
        events.append(
            LabEvent(
                index=i,
                direction=row.get("direction") or "",
                service_id=service_id,
                wire_case=wire_case,
                method=method,
                status=info.get("status") or "unresolved",
                body_len=body_len,
                body_sha256_16=digest,
                payload_summary=summarize_payload(method, service_body),
            )
        )
    sanitize_time_fields(events)
    return events


def sanitize_time_fields(events: list[LabEvent]) -> None:
    time_values: list[int] = []
    for event in events:
        summary = event.payload_summary
        for key in ("clientMilliseconds", "serverMilliseconds"):
            value = summary.get(key)
            if isinstance(value, int):
                time_values.append(value)
    if not time_values:
        return
    base = min(time_values)
    for event in events:
        summary = event.payload_summary
        client_ms = summary.pop("clientMilliseconds", None)
        server_ms = summary.pop("serverMilliseconds", None)
        if isinstance(client_ms, int):
            summary["client_ms_delta_from_first"] = client_ms - base
        if isinstance(server_ms, int):
            summary["server_ms_delta_from_first"] = server_ms - base
        if isinstance(client_ms, int) and isinstance(server_ms, int):
            summary["server_minus_client_ms"] = server_ms - client_ms


def write_jsonl(path: Path, events: Iterable[LabEvent]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for event in events:
            f.write(json.dumps(asdict(event), ensure_ascii=False, separators=(",", ":")) + "\n")


def write_report(path: Path, events: list[LabEvent]) -> None:
    by_service = Counter(event.service_id for event in events)
    by_method = Counter((event.service_id, event.wire_case, event.method) for event in events)
    req_times = [
        event.payload_summary.get("client_ms_delta_from_first")
        for event in events
        if event.method == "ReqServerTime" and event.payload_summary.get("client_ms_delta_from_first") is not None
    ]
    sync_times = [
        (
            event.payload_summary.get("client_ms_delta_from_first"),
            event.payload_summary.get("server_ms_delta_from_first"),
            event.payload_summary.get("server_minus_client_ms"),
        )
        for event in events
        if event.method == "SyncServerTime"
    ]
    sync_times = [x for x in sync_times if x[0] is not None or x[1] is not None]

    lines = [
        "# Offline Headless Lab Report",
        "",
        "This report is generated from local CSV analysis artifacts only. It does not connect to live servers and does not include full payloads.",
        "",
        "## Service Counts",
        "",
    ]
    for service_id, count in by_service.most_common():
        lines.append(f"- `{service_id}`: {count}")

    lines.extend(["", "## Method Counts", ""])
    for (service_id, wire_case, method), count in by_method.most_common():
        lines.append(f"- `{service_id}` `{wire_case}` `{method}`: {count}")

    if req_times:
        deltas = [b - a for a, b in zip(req_times, req_times[1:])]
        typical_delta = sorted(deltas)[len(deltas) // 2] if deltas else None
        lines.extend(
            [
                "",
                "## ReqServerTime",
                "",
                f"- Samples: {len(req_times)}",
                f"- Relative client time range: `{min(req_times)}` .. `{max(req_times)}` ms from first observed timestamp",
                f"- Typical delta: `{typical_delta}` ms",
            ]
        )

    if sync_times:
        lines.extend(["", "## SyncServerTime", ""])
        for client_delta, server_delta, diff in sync_times[:8]:
            lines.append(f"- client_delta=`{client_delta}` server_delta=`{server_delta}` server_minus_client=`{diff}` ms")

    lines.extend(
        [
            "",
            "## Local State Machine Sketch",
            "",
            "```text",
            "DISCONNECTED",
            "  -> GATEWAY_CONTROL_OBSERVED when 0x00113857 / 0x09d4a768 is present",
            "  -> WORLD_CONNECTED when 0x0626ad66 or 0x63335342 appears on dynamic world port",
            "WORLD_CONNECTED",
            "  -> TIME_SYNCING on ReqServerTime / SyncServerTime",
            "  -> AOI_SYNCING on SyncNearEntities / SyncNearDeltaInfo",
            "  -> ACTIVE_WORLD after repeated AOI deltas are observed",
            "```",
            "",
            "## Safety Boundary",
            "",
            "The generated JSONL is sanitized: only length, short hash, resolved method, protobuf-prefix summaries, and relative timing deltas are emitted. It is suitable for a localhost mock state machine, not for live login or packet replay.",
        ]
    )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def serve_events(events: list[LabEvent], host: str, port: int, delay: float) -> None:
    encoded = [
        (json.dumps(asdict(event), ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        for event in events
    ]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(1)
        print(f"offline mock listening on {host}:{port}, events={len(encoded)}")
        conn, addr = server.accept()
        with conn:
            print(f"client connected: {addr[0]}:{addr[1]}")
            for item in encoded:
                try:
                    conn.sendall(item)
                except (BrokenPipeError, ConnectionResetError):
                    print("client disconnected before all events were sent")
                    break
                if delay > 0:
                    time.sleep(delay)


# ---------------------------------------------------------------------------
# Client mode — enhanced with per-service method stats and --send-mock
# ---------------------------------------------------------------------------

# Known service-id → human label mapping
SERVICE_LABELS: dict[str, str] = {
    "0x00113857": "AntiCheatingReporter",
    "0x04a84519": "WorldLoginNtf",
    "0x0626ad66": "WorldProxy",
    "0x09d4a768": "ChitChatNtf",
    "0x1e0ebb49": "UnionNtf",
    "0x4979f6d5": "GrpcCharactorProxy",
    "0x49de34f5": "AceSdkNtf",
    "0x4ebfdf38": "ChitChatProxy",
    "0x56a39ca5": "GrpcCommunityNtf",
    "0x63335342": "WorldNtf",
    "0x6e6b6afc": "PathFindingProxy",
    "0x70a15f69": "CommunityProxy",
}


def _build_mock_service_frame(
    service_id: int,
    method_id: int,
    protobuf_body: bytes,
    u32_2: int = 1,
    u32_0: int = 0,
) -> bytes:
    """Build a minimal service frame (no outer frame wrapping)."""
    return struct.pack(
        ">IIII",
        u32_0,
        service_id,
        u32_2,
        method_id,
    ) + protobuf_body


MOCK_RESPONSES: dict[str, dict[str, Any]] = {
    # After ReqServerTime, we'd respond with SyncServerTime
    "ReqServerTime": {
        "service_id": "0x63335342",
        "method_id": 0x2B,
        "delay_events": 1,
        "description": "Respond with SyncServerTime after ReqServerTime",
    },
    # After seeing ConnectWorld, ack with loading
    "ConnectWorld": {
        "service_id": "0x04a84519",
        "method_id": 0x03,
        "delay_events": 2,
        "description": "Respond with NotifyEnterWorld after ConnectWorld",
    },
}


def run_client(
    host: str,
    port: int,
    max_events: int,
    send_mock: bool = False,
    mock_dest: str = "",
) -> None:
    state = "DISCONNECTED"
    counts: Counter[str] = Counter()
    # Per-service method tracking: (service_label, method) → count
    service_method_counts: Counter[tuple[str, str]] = Counter()
    rank = {
        "DISCONNECTED": 0,
        "GATEWAY_CONTROL_OBSERVED": 1,
        "WORLD_CONNECTED": 2,
        "TIME_SYNCING": 3,
        "AOI_SYNCING": 4,
        "ACTIVE_WORLD": 5,
    }
    pending_mock_after: int = -1  # send mock after this many more events
    mock_info: dict[str, Any] = {}

    def transition(next_state: str, index: int, method: str) -> None:
        nonlocal state
        if rank[next_state] <= rank[state]:
            return
        old = state
        state = next_state
        print(f"{index}: {old} -> {state} via {method}")

    def emit_mock(event_index: int, trigger_method: str) -> None:
        """Print what mock response would be sent for the given trigger."""
        rule = MOCK_RESPONSES.get(trigger_method)
        if not rule:
            return
        sid = parse_int(rule["service_id"])
        mid = rule["method_id"]
        label = SERVICE_LABELS.get(rule["service_id"], rule["service_id"])
        frame = _build_mock_service_frame(sid, mid, b"")
        print(
            f"  [mock] after {trigger_method} → would send {label}/0x{mid:04X} "
            f"(frame {len(frame)}B hex: {frame.hex()})"
        )

    with socket.create_connection((host, port), timeout=10) as sock:
        f = sock.makefile("r", encoding="utf-8", newline="\n")
        for i, line in enumerate(f):
            event = json.loads(line)
            method = event.get("method") or "unresolved"
            counts[method] += 1
            service_id = event.get("service_id", "")
            service_label = SERVICE_LABELS.get(service_id, service_id)
            service_method_counts[(service_label, method)] += 1

            if service_id in {"0x0626ad66", "0x63335342"}:
                transition("WORLD_CONNECTED", i, method)
            elif service_id in {"0x00113857", "0x09d4a768"}:
                transition("GATEWAY_CONTROL_OBSERVED", i, method)
            if method in {"ReqServerTime", "SyncServerTime"}:
                transition("TIME_SYNCING", i, method)
            elif method in {"SyncNearEntities", "SyncNearDeltaInfo"}:
                transition("AOI_SYNCING", i, method)
                if counts["SyncNearDeltaInfo"] >= 5:
                    transition("ACTIVE_WORLD", i, method)

            # ── Mock response logic ──
            if send_mock:
                if pending_mock_after == 0:
                    emit_mock(i, mock_info.get("trigger", ""))
                    pending_mock_after = -1
                    mock_info = {}
                elif pending_mock_after > 0:
                    pending_mock_after -= 1
                if method in MOCK_RESPONSES and pending_mock_after < 0:
                    mock_info = {"trigger": method}
                    pending_mock_after = MOCK_RESPONSES[method]["delay_events"]

            if max_events and i + 1 >= max_events:
                break

    # ── Summary output ──
    print("method_counts=" + json.dumps(dict(counts.most_common()), ensure_ascii=False))
    print(
        "service_method_counts="
        + json.dumps(
            {f"{svc}/{meth}": cnt for (svc, meth), cnt in service_method_counts.most_common()},
            ensure_ascii=False,
        )
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--analysis", type=Path, default=DEFAULT_ANALYSIS)
    common.add_argument("--rpc-map", type=Path, default=DEFAULT_RPC_MAP)
    common.add_argument("--out", type=Path, default=DEFAULT_OUT)

    sub.add_parser("build", parents=[common])

    serve = sub.add_parser("serve", parents=[common])
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=19080)
    serve.add_argument("--delay", type=float, default=0.0)

    client = sub.add_parser("client")
    client.add_argument("--host", default="127.0.0.1")
    client.add_argument("--port", type=int, default=19080)
    client.add_argument("--max-events", type=int, default=200)
    client.add_argument(
        "--send-mock",
        action="store_true",
        default=False,
        help="After receiving ReqServerTime / ConnectWorld, print the mock response that would be sent",
    )

    args = parser.parse_args()
    if args.cmd == "client":
        run_client(args.host, args.port, args.max_events, send_mock=args.send_mock)
        return 0

    events = build_events(args.analysis, args.rpc_map)
    args.out.mkdir(parents=True, exist_ok=True)
    write_jsonl(args.out / "sanitized_events.jsonl", events)
    write_report(args.out / "offline_headless_lab_report.md", events)
    summary = {
        "events": len(events),
        "out": str(args.out),
        "methods": dict(Counter(event.method for event in events)),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if args.cmd == "serve":
        serve_events(events, args.host, args.port, args.delay)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
