#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import glob
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

from scapy.all import IP, IPv6, Raw, TCP, PcapNgReader, PcapReader


KNOWN_SERVICES = {
    0x00113857: "AntiCheatingReporter.SendDataToSvr boundary",
    0x04A84519: "Zservice.WorldLoginNtfStub",
    0x0626AD66: "Zproxy.WorldProxy (ReqServerTime observed)",
    0x09D4A768: "Zservice.ChitChatNtfStub",
    0x1E0EBB49: "Zservice.UnionNtfStub",
    0x20B639B8: "Zservice.WorldActNtfStub",
    0x318768A2: "Zservice.MahjongNtfStub",
    0x4979F6D5: "Zproxy.GrpcCharactorProxy",
    0x49DE34F5: "Zservice.AceSdkNtfStub",
    0x4EBFDF38: "Zproxy.ChitChatProxy",
    0x56A39CA5: "Zservice.GrpcCommunityNtfStub",
    0x63335342: "Zservice.WorldNtfStub",
    0x6E6B6AFC: "Zproxy.PathFindingProxy",
    0x70A15F69: "Zproxy.CommunityProxy",
}

WORLD_SERVICE_IDS = {0x0626AD66, 0x63335342}
GATEWAY_SERVICE_IDS = {
    0x00113857,
    0x04A84519,
    0x09D4A768,
    0x1E0EBB49,
    0x4979F6D5,
    0x49DE34F5,
    0x4EBFDF38,
    0x56A39CA5,
}
EXPECTED_TYPES = {1, 2, 3, 4, 5, 6, 7, 8, 0x8002, 0x8003, 0x8006}


def open_capture(path: Path):
    try:
        return PcapNgReader(str(path))
    except Exception:
        return PcapReader(str(path))


def endpoint(pkt):
    if IP in pkt:
        return pkt[IP].src, pkt[IP].dst
    if IPv6 in pkt:
        return pkt[IPv6].src, pkt[IPv6].dst
    return None


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def ascii_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for b in data if b in (9, 10, 13) or 32 <= b < 127)
    return good / len(data)


def merge_segments(segments):
    if not segments:
        return b"", []
    segments = sorted(segments, key=lambda x: (x["seq"], x["time"], x["pkt_index"]))
    min_seq = min(s["seq"] for s in segments)
    cursor = min_seq
    out = bytearray()
    gaps = []
    for seg in segments:
        seq = seg["seq"]
        payload = seg["payload"]
        if seq > cursor:
            gaps.append({"offset": cursor - min_seq, "missing_len": seq - cursor})
            out.extend(b"\x00" * (seq - cursor))
            cursor = seq
        overlap = max(0, cursor - seq)
        if overlap >= len(payload):
            continue
        part = payload[overlap:]
        out.extend(part)
        cursor += len(part)
    return bytes(out), gaps


def parse_be_len_type_frames(data: bytes, max_frames=100000):
    frames = []
    offset = 0
    while offset + 6 <= len(data) and len(frames) < max_frames:
        frame_len = int.from_bytes(data[offset : offset + 4], "big")
        frame_type = int.from_bytes(data[offset + 4 : offset + 6], "big")
        if frame_len < 6 or frame_len > 16 * 1024 * 1024:
            break
        end = offset + frame_len
        if end > len(data):
            body = data[offset + 6 :]
            frames.append(
                {
                    "offset": offset,
                    "frame_len": frame_len,
                    "frame_type": frame_type,
                    "complete": False,
                    "body_len": len(body),
                    "body_entropy": entropy(body),
                    "body_ascii_ratio": ascii_ratio(body),
                    "body_head16": body[:16].hex(),
                }
            )
            break
        body = data[offset + 6 : end]
        frames.append(
            {
                "offset": offset,
                "frame_len": frame_len,
                "frame_type": frame_type,
                "complete": True,
                "body_len": len(body),
                "body_entropy": entropy(body),
                "body_ascii_ratio": ascii_ratio(body),
                "body_head16": body[:16].hex(),
            }
        )
        offset = end
    return frames, offset


def inner_frames(buf: bytes):
    off = 0
    idx = 0
    while off + 6 <= len(buf):
        ln = int.from_bytes(buf[off : off + 4], "big")
        typ = int.from_bytes(buf[off + 4 : off + 6], "big")
        if ln < 6 or off + ln > len(buf):
            break
        yield idx, typ, ln, buf[off + 6 : off + ln], off
        off += ln
        idx += 1


def u32be_at(buf: bytes, index: int):
    off = index * 4
    if off + 4 > len(buf):
        return None
    return int.from_bytes(buf[off : off + 4], "big")


def fmt_u32(value):
    if value is None:
        return ""
    return f"0x{value:08x}"


def extract_service_rows(port, direction, frames, data):
    rows = []
    for outer_index, fr in enumerate(frames):
        off = fr["offset"]
        frame_len = fr["frame_len"]
        outer_type = fr["frame_type"]
        body = data[off + 6 : off + frame_len]
        targets = []
        if outer_type in (1, 2):
            targets = [("", "", "", "", body, off + 6)]
        elif outer_type in (5, 6) and len(body) >= 4:
            seq = int.from_bytes(body[:4], "big")
            targets = [
                (seq, idx, typ, ilen, ibody, off + 6 + 4 + inner_off + 6)
                for idx, typ, ilen, ibody, inner_off in inner_frames(body[4:])
            ]

        for outer_seq, inner_index, inner_type, inner_len, ibody, body_stream_offset in targets:
            actual_type = outer_type if inner_type == "" else inner_type
            if actual_type not in (1, 2) or len(ibody) < 8:
                continue
            words = [u32be_at(ibody, i) for i in range(6)]
            service_id = words[1]
            call_or_seq = words[0]
            method_hint = words[3]
            rows.append(
                {
                    "port": port,
                    "direction": direction,
                    "outer_index": outer_index,
                    "outer_type": f"0x{outer_type:04x}",
                    "outer_seq": outer_seq,
                    "inner_index": inner_index,
                    "inner_len": inner_len,
                    "inner_type": f"0x{actual_type:04x}" if inner_index != "" else "",
                    "service_id": f"0x{service_id:08x}",
                    "service_id_int": service_id,
                    "known": KNOWN_SERVICES.get(service_id, "unknown"),
                    "call_or_seq": call_or_seq,
                    "method_hint": f"0x{method_hint:08x}" if method_hint is not None else "",
                    "service_body_len": len(ibody),
                    "service_body_head32": ibody[:32].hex(),
                    "service_body_stream_offset": body_stream_offset,
                    "service_id_stream_offset": body_stream_offset + 4,
                    "u32_3_stream_offset": body_stream_offset + 12 if len(ibody) >= 16 else "",
                    "service_body_u32_0_be": fmt_u32(words[0]),
                    "service_body_u32_1_be": fmt_u32(words[1]),
                    "service_body_u32_2_be": fmt_u32(words[2]),
                    "service_body_u32_3_be": fmt_u32(words[3]),
                    "service_body_u32_4_be": fmt_u32(words[4]),
                    "service_body_u32_5_be": fmt_u32(words[5]),
                    "frame_len": frame_len if inner_index == "" else len(ibody) + 6,
                }
            )
    return rows


def expand_inputs(inputs):
    files = []
    for item in inputs:
        p = Path(item)
        if p.is_dir():
            files.extend(sorted(p.glob("*.pcapng")))
            files.extend(sorted(p.glob("*.pcap")))
            continue
        matches = [Path(x) for x in glob.glob(item)]
        files.extend(matches or [p])
    unique = []
    seen = set()
    for f in files:
        rf = f.resolve()
        if rf not in seen and f.exists() and f.is_file():
            seen.add(rf)
            unique.append(f)
    return unique


def classify_flow(type_counts, service_ids):
    services = set(service_ids)
    types = set(type_counts)
    if services & WORLD_SERVICE_IDS or ({5, 6, 7, 8} & types and (types <= EXPECTED_TYPES)):
        return "world"
    if services & GATEWAY_SERVICE_IDS or ({1, 2, 3, 4} & types and not ({5, 6, 7, 8} & types)):
        return "gateway/control"
    if types <= EXPECTED_TYPES and type_counts:
        return "zrpc-like"
    return "unknown"


def write_csv(path: Path, rows, fields):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    ap = argparse.ArgumentParser(description="Analyze Star Resonance login/world passive captures without process hooks.")
    ap.add_argument("inputs", nargs="+", help="pcap/pcapng files, globs, or directories")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--local-ip", default="192.168.0.100")
    ap.add_argument("--min-bytes", type=int, default=24)
    args = ap.parse_args()

    files = expand_inputs(args.inputs)
    if not files:
        raise SystemExit("no capture files found")
    args.out.mkdir(parents=True, exist_ok=True)

    flows = defaultdict(lambda: {"c2s": [], "s2c": []})
    flow_meta = {}
    packet_count = 0

    for pcap in files:
        with open_capture(pcap) as reader:
            for pkt_index, pkt in enumerate(reader):
                packet_count += 1
                if TCP not in pkt or Raw not in pkt:
                    continue
                ep = endpoint(pkt)
                if not ep:
                    continue
                src, dst = ep
                sport = int(pkt[TCP].sport)
                dport = int(pkt[TCP].dport)
                payload = bytes(pkt[Raw].load)

                if src == args.local_ip:
                    client_ip, client_port, server_ip, server_port, direction = src, sport, dst, dport, "c2s"
                elif dst == args.local_ip:
                    client_ip, client_port, server_ip, server_port, direction = dst, dport, src, sport, "s2c"
                else:
                    continue

                key = (client_ip, client_port, server_ip, server_port)
                flow_meta[key] = {
                    "client": f"{client_ip}:{client_port}",
                    "server": f"{server_ip}:{server_port}",
                    "server_ip": server_ip,
                    "server_port": server_port,
                }
                flows[key][direction].append(
                    {
                        "pkt_index": packet_count * 1000000 + pkt_index,
                        "time": float(getattr(pkt, "time", 0.0)),
                        "seq": int(pkt[TCP].seq),
                        "payload": payload,
                    }
                )

    flow_rows = []
    frame_rows = []
    service_rows = []

    for key in sorted(flows):
        meta = flow_meta[key]
        direction_summaries = {}
        flow_service_ids = []
        for direction in ("c2s", "s2c"):
            data, gaps = merge_segments(flows[key][direction])
            frames, consumed = parse_be_len_type_frames(data)
            type_counts = Counter(f["frame_type"] for f in frames)
            parse_ok = bool(frames) and consumed == len(data) and all(f["frame_type"] in EXPECTED_TYPES for f in frames)
            svc_rows = extract_service_rows(meta["server_port"], direction, frames, data) if parse_ok else []
            service_rows.extend({**r, "client": meta["client"], "server": meta["server"]} for r in svc_rows)
            flow_service_ids.extend(r["service_id_int"] for r in svc_rows)

            for i, fr in enumerate(frames if parse_ok else []):
                frame_rows.append(
                    {
                        "client": meta["client"],
                        "server": meta["server"],
                        "server_port": meta["server_port"],
                        "direction": direction,
                        "frame_index": i,
                        **fr,
                    }
                )

            direction_summaries[direction] = {
                "segments": len(flows[key][direction]),
                "bytes": len(data),
                "gaps": len(gaps),
                "parse_ok": parse_ok,
                "frames": len(frames) if parse_ok else 0,
                "consumed": consumed,
                "trailing": len(data) - consumed,
                "type_counts": dict(type_counts) if parse_ok else {},
                "entropy": entropy(data),
                "head32": data[:32].hex(),
            }

        if direction_summaries["c2s"]["bytes"] + direction_summaries["s2c"]["bytes"] < args.min_bytes:
            continue

        combined_counts = Counter()
        for d in ("c2s", "s2c"):
            combined_counts.update(direction_summaries[d]["type_counts"])
        role = classify_flow(combined_counts, flow_service_ids)
        total_bytes = direction_summaries["c2s"]["bytes"] + direction_summaries["s2c"]["bytes"]
        total_frames = direction_summaries["c2s"]["frames"] + direction_summaries["s2c"]["frames"]
        if total_frames == 0:
            continue
        flow_rows.append(
            {
                **meta,
                "role": role,
                "total_bytes": total_bytes,
                "total_frames": total_frames,
                "c2s_bytes": direction_summaries["c2s"]["bytes"],
                "s2c_bytes": direction_summaries["s2c"]["bytes"],
                "c2s_frames": direction_summaries["c2s"]["frames"],
                "s2c_frames": direction_summaries["s2c"]["frames"],
                "type_counts": json.dumps(dict(combined_counts), ensure_ascii=False),
                "service_counts": json.dumps(
                    dict(Counter(f"0x{x:08x}" for x in flow_service_ids)),
                    ensure_ascii=False,
                ),
            }
        )

    flow_rows.sort(key=lambda r: (r["role"] != "world", r["role"] != "gateway/control", -int(r["total_bytes"])))

    write_csv(
        args.out / "flows.csv",
        flow_rows,
        [
            "role",
            "client",
            "server",
            "server_ip",
            "server_port",
            "total_bytes",
            "total_frames",
            "c2s_bytes",
            "s2c_bytes",
            "c2s_frames",
            "s2c_frames",
            "type_counts",
            "service_counts",
        ],
    )
    write_csv(
        args.out / "frames.csv",
        frame_rows,
        [
            "client",
            "server",
            "server_port",
            "direction",
            "frame_index",
            "offset",
            "frame_len",
            "frame_type",
            "complete",
            "body_len",
            "body_entropy",
            "body_ascii_ratio",
            "body_head16",
        ],
    )
    write_csv(
        args.out / "service_id_observations.csv",
        service_rows,
        [
            "client",
            "server",
            "port",
            "direction",
            "outer_index",
            "outer_type",
            "outer_seq",
            "inner_index",
            "inner_len",
            "inner_type",
            "service_id",
            "known",
            "call_or_seq",
            "method_hint",
            "service_body_len",
            "service_body_head32",
            "service_body_stream_offset",
            "service_id_stream_offset",
            "u32_3_stream_offset",
            "service_body_u32_0_be",
            "service_body_u32_1_be",
            "service_body_u32_2_be",
            "service_body_u32_3_be",
            "service_body_u32_4_be",
            "service_body_u32_5_be",
            "frame_len",
        ],
    )

    service_counts = Counter((r["server"], r["direction"], r["service_id"], r["known"]) for r in service_rows)
    summary = {
        "inputs": [str(p) for p in files],
        "packet_count": packet_count,
        "flows": flow_rows,
        "service_counts": [
            {"count": count, "server": k[0], "direction": k[1], "service_id": k[2], "known": k[3]}
            for k, count in service_counts.most_common()
        ],
    }
    (args.out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = ["# Passive Capture Summary", ""]
    lines.append(f"- Inputs: {len(files)} file(s)")
    lines.append(f"- Packets scanned: {packet_count}")
    lines.append("")
    lines.append("## Candidate Flows")
    for row in flow_rows[:20]:
        lines.append(
            f"- {row['role']}: {row['client']} -> {row['server']} "
            f"bytes={row['total_bytes']} frames={row['total_frames']} services={row['service_counts']}"
        )
    lines.append("")
    lines.append("## Service Counts")
    for item in summary["service_counts"][:30]:
        lines.append(
            f"- {item['count']}x {item['server']} {item['direction']} {item['service_id']} {item['known']}"
        )
    (args.out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"[OK] wrote {args.out / 'summary.md'}")
    print(f"[OK] wrote {args.out / 'flows.csv'}")
    print(f"[OK] wrote {args.out / 'service_id_observations.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
