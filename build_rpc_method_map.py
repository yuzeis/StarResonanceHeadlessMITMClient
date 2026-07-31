#!/usr/bin/env python3
"""
Build a conservative RPC method evidence map from dumped Lua/C# metadata and
observed packet rows.

The important rule in this script is negative: protobuf nested message order is
not treated as the wire method id. Lua integer constants, C# interface slots,
packet fields, and IDA dispatch evidence are kept as separate evidence sources.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


RESEARCH_ROOT = Path(r"D:\StarResonanceResearch")
DUMP_ROOT = RESEARCH_ROOT / "tools" / "dump" / "outputs"
LUA_ROOT = DUMP_ROOT / "StarResonanceTool" / "Lua"
PROTO_ROOT = DUMP_ROOT / "StarResonanceTool" / "Proto" / "zproto"
DUMP_CS = DUMP_ROOT / "Il2CppDumper" / "dump.cs"

WORLD_PROXY_LUA = LUA_ROOT / "zproxy" / "world_proxy.luac"
CHITCHAT_PROXY_LUA = LUA_ROOT / "zproxy" / "chit_chat_proxy.luac"
GRPC_CHARACTOR_PROXY_LUA = LUA_ROOT / "zproxy" / "grpc_charactor_proxy.luac"
WORLD_NTF_LUA = LUA_ROOT / "zservice" / "world_ntf_gen.luac"
CHITCHAT_NTF_LUA = LUA_ROOT / "zservice" / "chit_chat_ntf_gen.luac"
UNION_NTF_LUA = LUA_ROOT / "zservice" / "union_ntf_gen.luac"
ACE_SDK_NTF_LUA = LUA_ROOT / "zservice" / "ace_sdk_ntf_gen.luac"
GRPC_COMMUNITY_NTF_LUA = LUA_ROOT / "zservice" / "grpc_community_ntf_gen.luac"
WORLD_LOGIN_NTF_LUA = LUA_ROOT / "zservice" / "world_login_ntf_gen.luac"
WORLD_PROTO = PROTO_ROOT / "serv_world.proto"
WORLD_NTF_PROTO = PROTO_ROOT / "serv_world_ntf.proto"

SERVICE_WORLD = 0x0626AD66
SERVICE_WORLD_NTF = 0x63335342
SERVICE_ACE = 0x00113857
SERVICE_CHITCHAT_PROXY = 0x4EBFDF38
SERVICE_GRPC_CHARACTOR_PROXY = 0x4979F6D5
SERVICE_CHITCHAT_NTF = 0x09D4A768
SERVICE_UNION_NTF = 0x1E0EBB49
SERVICE_ACE_SDK_NTF = 0x49DE34F5
SERVICE_GRPC_COMMUNITY_NTF = 0x56A39CA5
SERVICE_WORLD_LOGIN_NTF = 0x04A84519

METHOD_FIELD_U32_4_SERVICES = {
    SERVICE_CHITCHAT_PROXY,
    SERVICE_GRPC_CHARACTOR_PROXY,
}


IDA_WORLD_NTF_CASES = {
    6: {
        "target": "0x1858E89AD",
        "stub_slot": 6,
        "method_name": "SyncNearEntities",
        "publisher_offset": "0x48",
        "type_global": "qword_1896AFE68",
        "evidence": "case 6 branch calls handler with r8d=6 and publishes [rdi+0x48]",
    },
    22: {
        "target": "0x1858E9B33",
        "stub_slot": 19,
        "method_name": "SyncContainerDirtyData",
        "publisher_offset": "0xB0",
        "type_global": "qword_1896B9D70",
        "evidence": "case 22 branch uses ecx=0x13 and publishes [rdi+0xB0]",
    },
    43: {
        "target": "0x1858EA476",
        "stub_slot": 26,
        "method_name": "SyncServerTime",
        "publisher_offset": "0xE8",
        "type_global": "qword_1896B9C70",
        "evidence": "case 43 branch calls handler with r8d=0x1A and publishes [rdi+0xE8]",
    },
    45: {
        "target": "0x1858EA608",
        "stub_slot": 27,
        "method_name": "SyncNearDeltaInfo",
        "publisher_offset": "0xF0",
        "type_global": "qword_1896AFE28",
        "evidence": "case 45 branch calls handler with r8d=0x1B and publishes [rdi+0xF0]",
    },
}

GATEWAY_LUA_METHODS = [
    {
        "source": str(CHITCHAT_NTF_LUA),
        "service": "ChitChatNtf",
        "service_id": SERVICE_CHITCHAT_NTF,
        "method_id": 1,
        "method_name": "NotifyNewestChitChatMsgs",
        "confidence": "lua-service-constant",
    },
    {
        "source": str(UNION_NTF_LUA),
        "service": "UnionNtf",
        "service_id": SERVICE_UNION_NTF,
        "method_id": 15,
        "method_name": "NotifyMemberOnline",
        "confidence": "lua-service-constant",
    },
]

STATIC_OBSERVED_CASES = {
    (SERVICE_ACE_SDK_NTF, 1): {
        "method_name": "NotifyAntiData",
        "status": "ida-csharp-dispatch",
        "evidence": (
            "AceSdkNtfStub::GetMethodName 0x1858E24E0 returns the first "
            "method string for id 1; OnCallStub 0x1858E2790 dispatches only "
            "id 1 to IAceSdkNtfStub slot 1 / NotifyAntiData."
        ),
    },
    (SERVICE_WORLD_LOGIN_NTF, 2): {
        "method_name": "NotifyKickOutOff",
        "status": "ida-csharp-dispatch",
        "evidence": (
            "WorldLoginNtfStub::GetMethodName 0x1858E4430 handles id 2; "
            "OnCallStub 0x1858E47E0 first branch targets publisher offset "
            "0x20 and IWorldLoginNtfStub slot 1 / NotifyKickOutOff."
        ),
    },
    (SERVICE_WORLD_LOGIN_NTF, 3): {
        "method_name": "NotifyEnterWorld",
        "status": "ida-csharp-dispatch",
        "evidence": (
            "WorldLoginNtfStub::GetMethodName 0x1858E4430 handles id 3; "
            "OnCallStub 0x1858E47E0 second branch targets publisher offset "
            "0x28 and IWorldLoginNtfStub slot 2 / NotifyEnterWorld."
        ),
    },
}


@dataclass
class LuaConstant:
    index: int
    offset: int
    kind: str
    value: Any


@dataclass
class LuaProto:
    start: int
    source: str = ""
    constants: list[LuaConstant] = field(default_factory=list)
    children: list["LuaProto"] = field(default_factory=list)


class LuaChunkReader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.cint_size = 4
        self.sizet_size = 8
        self.instruction_size = 4
        self.integer_size = 8
        self.number_size = 8

    def need(self, n: int) -> None:
        if self.pos + n > len(self.data):
            raise ValueError(f"truncated lua chunk at 0x{self.pos:x}, need {n}")

    def read(self, n: int) -> bytes:
        self.need(n)
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.read(1)[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def i64(self) -> int:
        return struct.unpack("<q", self.read(8))[0]

    def f64(self) -> float:
        return struct.unpack("<d", self.read(8))[0]

    def size_t(self) -> int:
        if self.sizet_size == 8:
            return struct.unpack("<Q", self.read(8))[0]
        if self.sizet_size == 4:
            return struct.unpack("<I", self.read(4))[0]
        raise ValueError(f"unsupported size_t width {self.sizet_size}")

    def string(self) -> str:
        first = self.u8()
        if first == 0:
            return ""
        size = self.size_t() if first == 0xFF else first
        if size <= 0:
            return ""
        raw = self.read(size - 1)
        return raw.decode("utf-8", errors="replace")

    def parse_header(self) -> None:
        sig = self.read(4)
        if sig != b"\x1bLua":
            raise ValueError("not a Lua bytecode chunk")
        self.read(1)  # version
        self.read(1)  # format
        self.read(6)  # LUAC_DATA
        self.cint_size = self.u8()
        self.sizet_size = self.u8()
        self.instruction_size = self.u8()
        self.integer_size = self.u8()
        self.number_size = self.u8()
        self.read(self.integer_size)  # LUAC_INT
        self.read(self.number_size)  # LUAC_NUM
        self.read(1)  # main upvalue count

    def parse_proto(self) -> LuaProto:
        start = self.pos
        proto = LuaProto(start=start)
        proto.source = self.string()
        self.read(4)  # line defined
        self.read(4)  # last line defined
        self.read(1)  # num params
        self.read(1)  # is vararg
        self.read(1)  # max stack

        code_count = self.u32()
        self.read(code_count * self.instruction_size)

        const_count = self.u32()
        for idx in range(const_count):
            off = self.pos
            tag = self.u8()
            if tag == 0:
                proto.constants.append(LuaConstant(idx, off, "nil", None))
            elif tag == 1:
                proto.constants.append(LuaConstant(idx, off, "bool", bool(self.u8())))
            elif tag == 3:
                proto.constants.append(LuaConstant(idx, off, "number", self.f64()))
            elif tag == 19:
                proto.constants.append(LuaConstant(idx, off, "int", self.i64()))
            elif tag in (4, 20):
                proto.constants.append(LuaConstant(idx, off, "string", self.string()))
            else:
                raise ValueError(f"unsupported Lua constant tag 0x{tag:x} at 0x{off:x}")

        upvalue_count = self.u32()
        self.read(upvalue_count * 2)

        proto_count = self.u32()
        for _ in range(proto_count):
            proto.children.append(self.parse_proto())

        lineinfo_count = self.u32()
        self.read(lineinfo_count * 4)

        locvar_count = self.u32()
        for _ in range(locvar_count):
            self.string()
            self.read(8)

        upvalue_name_count = self.u32()
        for _ in range(upvalue_name_count):
            self.string()

        return proto


def iter_lua_protos(proto: LuaProto) -> Iterable[LuaProto]:
    yield proto
    for child in proto.children:
        yield from iter_lua_protos(child)


def parse_lua(path: Path) -> LuaProto:
    reader = LuaChunkReader(path.read_bytes())
    reader.parse_header()
    return reader.parse_proto()


def hex32(v: int | None) -> str:
    if v is None:
        return ""
    return f"0x{v & 0xFFFFFFFF:08x}"


def extract_world_proxy_lua(path: Path) -> list[dict[str, Any]]:
    root = parse_lua(path)
    rows: list[dict[str, Any]] = []
    for proto in iter_lua_protos(root):
        constants = proto.constants
        has_service = [c for c in constants if c.kind == "int" and c.value == SERVICE_WORLD]
        names = [
            c
            for c in constants
            if c.kind == "string"
            and isinstance(c.value, str)
            and c.value.startswith("zproto.World.")
        ]
        if not has_service or not names:
            continue

        name_const = next((c for c in names if not str(c.value).endswith("_Ret")), names[0])
        method_name = str(name_const.value).split(".")[-1]
        method_name = method_name.removesuffix("_Ret")
        service_const = has_service[0]
        method_const = next(
            (
                c
                for c in constants
                if c.kind == "int"
                and c.index > service_const.index
                and c.value not in (SERVICE_WORLD, 0)
            ),
            None,
        )
        if method_const is None:
            continue
        rows.append(
            {
                "source": str(path),
                "service": "World",
                "service_id": SERVICE_WORLD,
                "service_id_hex": hex32(SERVICE_WORLD),
                "method_id": int(method_const.value),
                "method_id_hex": hex32(int(method_const.value)),
                "method_name": method_name,
                "proto_start": proto.start,
                "proto_start_hex": f"0x{proto.start:x}",
                "name_const_offset": f"0x{name_const.offset:x}",
                "service_const_offset": f"0x{service_const.offset:x}",
                "method_const_offset": f"0x{method_const.offset:x}",
                "confidence": "lua-proxy-constant",
            }
        )
    return dedupe_rows(rows, ("service_id", "method_id", "method_name"))


def extract_proxy_lua(path: Path, service_id: int, service_name: str) -> list[dict[str, Any]]:
    root = parse_lua(path)
    rows: list[dict[str, Any]] = []
    prefix = f"zproto.{service_name}."
    for proto in iter_lua_protos(root):
        constants = proto.constants
        has_service = [c for c in constants if c.kind == "int" and c.value == service_id]
        names = [
            c
            for c in constants
            if c.kind == "string"
            and isinstance(c.value, str)
            and c.value.startswith(prefix)
        ]
        if not has_service or not names:
            continue
        name_const = next((c for c in names if not str(c.value).endswith("_Ret")), names[0])
        method_name = str(name_const.value).split(".")[-1].removesuffix("_Ret")
        service_const = has_service[0]
        method_const = next(
            (
                c
                for c in constants
                if c.kind == "int"
                and c.index > service_const.index
                and c.value not in (service_id, 0)
            ),
            None,
        )
        if method_const is None:
            continue
        rows.append(
            {
                "source": str(path),
                "service": service_name,
                "service_id": service_id,
                "service_id_hex": hex32(service_id),
                "method_id": int(method_const.value),
                "method_id_hex": hex32(int(method_const.value)),
                "method_name": method_name,
                "proto_start": proto.start,
                "proto_start_hex": f"0x{proto.start:x}",
                "name_const_offset": f"0x{name_const.offset:x}",
                "service_const_offset": f"0x{service_const.offset:x}",
                "method_const_offset": f"0x{method_const.offset:x}",
                "confidence": "lua-proxy-constant",
            }
        )
    return dedupe_rows(rows, ("service_id", "method_id", "method_name"))


def extract_service_ntf_lua(path: Path, service_id: int, service_name: str) -> list[dict[str, Any]]:
    root = parse_lua(path)
    rows: list[dict[str, Any]] = []
    prefix = f"zproto.{service_name}."
    for proto in iter_lua_protos(root):
        constants = proto.constants
        name_consts = [
            c
            for c in constants
            if c.kind == "string"
            and isinstance(c.value, str)
            and c.value.startswith(prefix)
        ]
        if not name_consts:
            continue
        by_index = {c.index: c for c in constants}
        for name_const in name_consts:
            method_name = str(name_const.value).split(".")[-1].removesuffix("_Ret")
            method_const = next(
                (
                    by_index[i]
                    for i in range(name_const.index - 1, -1, -1)
                    if (i in by_index)
                    and by_index[i].kind == "int"
                    and by_index[i].value not in (0, service_id)
                    and 0 < int(by_index[i].value) <= 0x7FFFFFFF
                ),
                None,
            )
            if method_const is None:
                continue
            rows.append(
                {
                    "source": str(path),
                    "service": service_name,
                    "service_id": service_id,
                    "service_id_hex": hex32(service_id),
                    "method_id": int(method_const.value),
                    "method_id_hex": hex32(int(method_const.value)),
                    "method_name": method_name,
                    "proto_start": proto.start,
                    "proto_start_hex": f"0x{proto.start:x}",
                    "name_const_offset": f"0x{name_const.offset:x}",
                    "service_const_offset": "",
                    "method_const_offset": f"0x{method_const.offset:x}",
                    "confidence": "lua-service-constant",
                }
            )
    return dedupe_rows(rows, ("service_id", "method_id", "method_name"))


def extract_world_ntf_lua(path: Path) -> list[dict[str, Any]]:
    root = parse_lua(path)
    rows: list[dict[str, Any]] = []
    for proto in iter_lua_protos(root):
        constants = proto.constants
        name_consts = [
            c
            for c in constants
            if c.kind == "string"
            and isinstance(c.value, str)
            and c.value.startswith("zproto.WorldNtf.")
        ]
        if not name_consts:
            continue
        by_index = {c.index: c for c in constants}
        name_indices = [c.index for c in name_consts]
        for pos, name_const in enumerate(name_consts):
            next_index = name_indices[pos + 1] if pos + 1 < len(name_indices) else 10**9
            window = [
                c
                for i in range(name_const.index + 1, next_index)
                if (c := by_index.get(i)) is not None and c.kind == "int"
            ]
            candidates = [
                c
                for c in window
                if c.value not in (0, 1, SERVICE_WORLD_NTF)
                and 0 < int(c.value) <= 0x7FFFFFFF
            ]
            if not candidates:
                continue
            method_const = candidates[-1]
            method_name = str(name_const.value).split(".")[-1].removesuffix("_Ret")
            rows.append(
                {
                    "source": str(path),
                    "service": "WorldNtf",
                    "service_id": SERVICE_WORLD_NTF,
                    "service_id_hex": hex32(SERVICE_WORLD_NTF),
                    "method_id": int(method_const.value),
                    "method_id_hex": hex32(int(method_const.value)),
                    "method_name": method_name,
                    "proto_start": proto.start,
                    "proto_start_hex": f"0x{proto.start:x}",
                    "name_const_offset": f"0x{name_const.offset:x}",
                    "service_const_offset": "",
                    "method_const_offset": f"0x{method_const.offset:x}",
                    "confidence": "lua-ntf-constant/speculation",
                }
            )

        enter_game = [c for c in constants if c.kind == "string" and c.value == "EnterGame"]
        for name_const in enter_game:
            window = [
                c
                for c in constants
                if c.kind == "int"
                and c.index > name_const.index
                and c.value not in (0, 1, SERVICE_WORLD_NTF)
            ]
            if not window:
                continue
            method_const = window[0]
            rows.append(
                {
                    "source": str(path),
                    "service": "WorldNtf",
                    "service_id": SERVICE_WORLD_NTF,
                    "service_id_hex": hex32(SERVICE_WORLD_NTF),
                    "method_id": int(method_const.value),
                    "method_id_hex": hex32(int(method_const.value)),
                    "method_name": "EnterGame",
                    "proto_start": proto.start,
                    "proto_start_hex": f"0x{proto.start:x}",
                    "name_const_offset": f"0x{name_const.offset:x}",
                    "service_const_offset": "",
                    "method_const_offset": f"0x{method_const.offset:x}",
                    "confidence": "lua-ntf-constant/speculation",
                }
            )
    return dedupe_rows(rows, ("service_id", "method_id", "method_name"))


def dedupe_rows(rows: list[dict[str, Any]], keys: tuple[str, ...]) -> list[dict[str, Any]]:
    seen = set()
    out = []
    for row in rows:
        key = tuple(row.get(k) for k in keys)
        if key in seen:
            continue
        seen.add(key)
        out.append(row)
    return out


def gateway_lua_methods() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in GATEWAY_LUA_METHODS:
        service_id = int(item["service_id"])
        method_id = int(item["method_id"])
        rows.append(
            {
                "source": item["source"],
                "service": item["service"],
                "service_id": service_id,
                "service_id_hex": hex32(service_id),
                "method_id": method_id,
                "method_id_hex": hex32(method_id),
                "method_name": item["method_name"],
                "proto_start": "",
                "proto_start_hex": "",
                "name_const_offset": "",
                "service_const_offset": "",
                "method_const_offset": "",
                "confidence": item["confidence"],
            }
        )
    return rows


def extract_csharp_interfaces(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    current_interface = ""
    depth = 0
    pending_slot: int | None = None
    interface_re = re.compile(r"public interface (IWorldNtfStub|IWorldProxy)\b")
    slot_re = re.compile(r"Slot:\s*(\d+)")
    method_re = re.compile(r"\s*public abstract\s+(.+?)\s+([A-Za-z_][A-Za-z0-9_]*)\((.*)\);")

    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, 1):
            m_int = interface_re.search(line)
            if m_int:
                current_interface = m_int.group(1)
                depth = line.count("{") - line.count("}")
                pending_slot = None
                continue
            if not current_interface:
                continue
            depth += line.count("{") - line.count("}")
            if depth < 0 or line.startswith("// Namespace:"):
                current_interface = ""
                pending_slot = None
                continue
            m_slot = slot_re.search(line)
            if m_slot:
                pending_slot = int(m_slot.group(1))
                continue
            m_method = method_re.match(line)
            if not m_method or pending_slot is None:
                continue
            ret, name, params = m_method.groups()
            if current_interface == "IWorldProxy":
                service = "World"
                service_id = SERVICE_WORLD
                wire_id = pending_slot + 1
            else:
                service = "WorldNtf"
                service_id = SERVICE_WORLD_NTF
                wire_id = pending_slot
            rows.append(
                {
                    "interface": current_interface,
                    "service": service,
                    "service_id": service_id,
                    "service_id_hex": hex32(service_id),
                    "slot": pending_slot,
                    "wire_id_candidate": wire_id,
                    "wire_id_candidate_hex": hex32(wire_id),
                    "method_name": name,
                    "return_type": ret,
                    "params": params,
                    "line": line_no,
                    "evidence": f"{path}:{line_no}",
                }
            )
            pending_slot = None
    return rows


def extract_proto_nested(path: Path, root_name: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    message_re = re.compile(r"^\s*message\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
    in_root = False
    depth = 0
    order = 0
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, 1):
            m = message_re.match(line)
            if m and m.group(1) == root_name and not in_root:
                in_root = True
                depth = line.count("{") - line.count("}")
                continue
            if not in_root:
                continue
            if m and depth >= 1 and m.group(1) != root_name:
                order += 1
                rows.append(
                    {
                        "file": str(path),
                        "root_message": root_name,
                        "nested_order": order,
                        "nested_message": m.group(1),
                        "line": line_no,
                        "is_method_id": "false",
                        "note": "protobuf nested order only; not a wire method id",
                    }
                )
            depth += line.count("{") - line.count("}")
            if depth <= 0:
                in_root = False
    return rows


def parse_u32_hex(value: str) -> int | None:
    value = (value or "").strip()
    if not value:
        return None
    try:
        return int(value, 16 if value.lower().startswith("0x") else 10)
    except ValueError:
        return None


def parse_req_server_time_values(rows: list[dict[str, str]]) -> list[int]:
    values: list[int] = []
    for row in rows:
        head = row.get("service_body_head32") or ""
        try:
            data = bytes.fromhex(head)
        except ValueError:
            continue
        payload = data[16:]
        if len(payload) < 2 or payload[0] != 0x08:
            continue
        value = 0
        shift = 0
        for by in payload[1:]:
            value |= (by & 0x7F) << shift
            shift += 7
            if by < 0x80:
                values.append(value)
                break
    return values


def load_service_rows(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def load_world_ntf_ida_cases(path: Path) -> dict[int, dict[str, Any]]:
    if not path.exists():
        return IDA_WORLD_NTF_CASES
    cases: dict[int, dict[str, Any]] = {}
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            method = row.get("resolved_method") or ""
            if not method:
                continue
            try:
                wire_case = int(row.get("wire_case") or row.get("wire_case_hex") or "0", 0)
            except ValueError:
                continue
            try:
                stub_slot: int | str = int(row.get("stub_slot") or "0")
            except ValueError:
                stub_slot = row.get("stub_slot") or ""
            cases[wire_case] = {
                "target": row.get("target") or "",
                "stub_slot": stub_slot,
                "method_name": method,
                "publisher_offset": row.get("publisher_offset") or "",
                "type_global": row.get("type_global") or "",
                "evidence": (
                    f"IDA extracted branch target {row.get('target')}; "
                    f"slot {row.get('stub_slot')}; publisher {row.get('publisher_offset')}"
                ),
            }
    return cases or IDA_WORLD_NTF_CASES


def analyze_observed_rows(
    rows: list[dict[str, str]],
    csharp_rows: list[dict[str, Any]],
    lua_rows: list[dict[str, Any]],
    ida_cases: dict[int, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    groups: dict[tuple[str, str, int], list[dict[str, str]]] = defaultdict(list)
    service_profiles: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        sid = (row.get("service_id") or "").lower()
        direction = row.get("direction") or ""
        u32_3 = parse_u32_hex(row.get("service_body_u32_3_be") or row.get("method_hint") or "")
        if sid:
            service_profiles[(sid, direction)].append(row)
        if sid and u32_3 is not None:
            groups[(sid, direction, u32_3)].append(row)

    csharp_by_service_method: dict[tuple[int, int], list[dict[str, Any]]] = defaultdict(list)
    for row in csharp_rows:
        csharp_by_service_method[(int(row["service_id"]), int(row["wire_id_candidate"]))].append(row)

    lua_by_service_method: dict[tuple[int, int], list[dict[str, Any]]] = defaultdict(list)
    for row in lua_rows:
        lua_by_service_method[(int(row["service_id"]), int(row["method_id"]))].append(row)

    observed: list[dict[str, Any]] = []
    for (sid_hex, direction, u32_3), grows in sorted(groups.items()):
        sid = int(sid_hex, 16)
        body_lens = [int(r["service_body_len"]) for r in grows if (r.get("service_body_len") or "").isdigit()]
        ports = sorted({r.get("port", "") for r in grows if r.get("port")})
        known_names = sorted({r.get("known", "") for r in grows if r.get("known")})
        u32_4_values = [
            parse_u32_hex(r.get("service_body_u32_4_be") or "")
            for r in grows
        ]
        u32_4_values = [v for v in u32_4_values if v is not None]
        u32_4_unique = sorted(set(u32_4_values))
        u32_4_method = u32_4_unique[0] if len(u32_4_unique) == 1 else None
        csharp = csharp_by_service_method.get((sid, u32_3), [])
        lua = lua_by_service_method.get((sid, u32_3), [])
        alt_lua = (
            lua_by_service_method.get((sid, u32_4_method), [])
            if sid in METHOD_FIELD_U32_4_SERVICES and u32_4_method is not None
            else []
        )
        ida_case = ida_cases.get(u32_3) if sid == SERVICE_WORLD_NTF else None
        static_case = STATIC_OBSERVED_CASES.get((sid, u32_3))
        ida = (
            f"OnCallStub wire case {u32_3} target {ida_case['target']}: "
            f"{ida_case['method_name']} slot {ida_case['stub_slot']} "
            f"publisher {ida_case['publisher_offset']}"
            if ida_case
            else ""
        )
        annotation = ""
        status = "unresolved"
        if sid == SERVICE_ACE:
            annotation = "service_body_u32_3_be is monotonically increasing in this capture; sequence/call-id-like, not method id"
            status = "not-method/sequence-like"
        elif sid in METHOD_FIELD_U32_4_SERVICES:
            if alt_lua:
                annotation = (
                    "service_body_u32_3_be is sequence/call-id-like for this proxy; "
                    f"service_body_u32_4_be {hex32(u32_4_method)} matches Lua proxy method"
                )
                status = "lua/u32_4-method"
            else:
                annotation = (
                    "service_body_u32_3_be is sequence/call-id-like for this proxy; "
                    "service_body_u32_4_be has no current Lua/C# candidate"
                )
                status = "unresolved/u32_4-miss"
        elif sid == SERVICE_WORLD and u32_3 == 5 and any(r["method_name"] == "ReqServerTime" for r in csharp):
            time_values = parse_req_server_time_values(grows)
            if time_values:
                deltas = [b - a for a, b in zip(time_values, time_values[1:])]
                typical_delta = sorted(deltas)[len(deltas) // 2] if deltas else ""
                annotation = (
                    "matches C# ReqServerTime and payload is protobuf field 1 varint "
                    f"clientMilliseconds; values span {min(time_values)}..{max(time_values)}, "
                    f"typical delta {typical_delta} ms"
                )
                status = "csharp+payload"
            else:
                annotation = "matches C# ReqServerTime candidate, payload pattern not parsed"
                status = "csharp"
        elif static_case:
            annotation = static_case["evidence"]
            status = static_case["status"]
        elif ida_case:
            direct_names = {r["method_name"] for r in csharp}
            if direct_names and ida_case["method_name"] not in direct_names:
                annotation = "native dispatch maps this wire case to a different C# slot than direct numeric slot order"
                status = "ida-dispatch/conflicts-direct-slot"
            else:
                annotation = "native dispatch maps this wire case to the same method as direct slot evidence"
                status = "ida-dispatch"
        elif csharp:
            annotation = "matches C# interface wire-id candidate"
            status = "csharp"
        elif lua:
            annotation = "matches Lua constant candidate"
            status = "lua"
        elif ida:
            annotation = "native dispatch case exists, but no name recovered from current C#/Lua evidence"
            status = "native-dispatch-only"

        observed.append(
            {
                "service_id": sid_hex,
                "direction": direction,
                "u32_3_decimal": u32_3,
                "u32_3_hex": hex32(u32_3),
                "count": len(grows),
                "ports": ";".join(ports),
                "known_labels": ";".join(known_names),
                "body_len_min": min(body_lens) if body_lens else "",
                "body_len_max": max(body_lens) if body_lens else "",
                "csharp_candidates": ";".join(f"{r['method_name']}@slot{r['slot']}" for r in csharp),
                "lua_candidates": ";".join(
                    f"{r['method_name']}@{r['method_id_hex']}"
                    for r in (alt_lua if sid in METHOD_FIELD_U32_4_SERVICES else lua)
                ),
                "method_field": (
                    "service_body_u32_4_be"
                    if sid in METHOD_FIELD_U32_4_SERVICES
                    else "service_body_u32_3_be"
                ),
                "method_field_value": (
                    hex32(u32_4_method)
                    if sid in METHOD_FIELD_U32_4_SERVICES and u32_4_method is not None
                    else hex32(u32_3)
                ),
                "ida_method_candidate": (
                    static_case["method_name"]
                    if static_case
                    else ida_case["method_name"] if ida_case else ""
                ),
                "ida_stub_slot": ida_case["stub_slot"] if ida_case else "",
                "ida_publisher_offset": ida_case["publisher_offset"] if ida_case else "",
                "ida_type_global": ida_case["type_global"] if ida_case else "",
                "ida_evidence": static_case["evidence"] if static_case else ida,
                "status": status,
                "annotation": annotation,
            }
        )

    profiles: list[dict[str, Any]] = []
    for (sid_hex, direction), srows in sorted(service_profiles.items()):
        values = [
            parse_u32_hex(r.get("service_body_u32_3_be") or r.get("method_hint") or "")
            for r in srows
        ]
        values = [v for v in values if v is not None]
        increasing = all(a < b for a, b in zip(values, values[1:])) if len(values) > 1 else False
        profiles.append(
            {
                "service_id": sid_hex,
                "direction": direction,
                "rows": len(srows),
                "distinct_u32_3": len(set(values)),
                "min_u32_3": hex32(min(values)) if values else "",
                "max_u32_3": hex32(max(values)) if values else "",
                "strictly_increasing_in_capture_order": str(increasing).lower(),
                "known_labels": ";".join(sorted({r.get("known", "") for r in srows if r.get("known")})),
            }
        )
    return observed, profiles


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fieldnames is None:
        keys: list[str] = []
        for row in rows:
            for key in row:
                if key not in keys:
                    keys.append(key)
        fieldnames = keys
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def build_findings(
    observed: list[dict[str, Any]],
    lua_rows: list[dict[str, Any]],
    csharp_rows: list[dict[str, Any]],
    proto_rows: list[dict[str, Any]],
    ida_cases: dict[int, dict[str, Any]],
) -> str:
    by_key = {(r["service_id"], r["u32_3_hex"]): r for r in observed}
    key_rows = [
        by_key.get(("0x0626ad66", "0x00000005")),
        by_key.get(("0x09d4a768", "0x00000001")),
        by_key.get(("0x1e0ebb49", "0x0000000f")),
        by_key.get(("0x63335342", "0x00000006")),
        by_key.get(("0x63335342", "0x00000016")),
        by_key.get(("0x63335342", "0x0000002b")),
        by_key.get(("0x63335342", "0x0000002d")),
    ]
    key_rows = [r for r in key_rows if r]

    lines = [
        "# RPC method map findings",
        "",
        "## Current conclusion",
        "",
        "- `service_body_u32_3_be` is a per-service dispatch field in the World/WorldNtf flows, but it is not a universal method id field.",
        "- For `0x00113857`, the same field is strictly increasing in the capture and should be treated as sequence/call-id-like, not a method id.",
        "- Protobuf nested message order is structural metadata only. It is written to CSV for reference, but `is_method_id=false`.",
        "- Lua constants provide useful method-id evidence for generated proxy/stub code, but the WorldNtf Lua export is not a complete substitute for native dispatch.",
        "",
        "## Packet-backed candidates",
        "",
        "| service | u32_3 | count | status | Lua/metadata candidate | IDA dispatch | C# candidate | IDA evidence |",
        "|---|---:|---:|---|---|---|---|---|",
    ]
    for row in key_rows:
        lines.append(
            "| {service_id} | {u32_3_hex} | {count} | {status} | {lua_candidates} | {ida_method_candidate} | {csharp_candidates} | {ida_evidence} |".format(
                **{k: str(v).replace("|", "/") for k, v in row.items()}
            )
        )

    proxy_lua = [r for r in lua_rows if r["service_id"] == SERVICE_WORLD]
    ntf_lua = [r for r in lua_rows if r["service_id"] == SERVICE_WORLD_NTF]
    inspected_lines = []
    for wire_case in (6, 22, 43, 45):
        case = ida_cases.get(wire_case)
        if not case:
            continue
        inspected_lines.append(
            f"  - wire `{wire_case} -> {case.get('target')}`: "
            f"handler slot `{case.get('stub_slot')}`, publisher `{case.get('publisher_offset')}`, "
            f"`{case.get('method_name')}`."
        )
    lines.extend(
        [
            "",
            "## IDA evidence already gathered",
            "",
            "- `0x1858E4E40` (`WorldNtfStub::GetMethodName` from dump.cs RVA `0x58E4E40`): method id is moved from `edx` into `ebx`; switch-like logic includes low ids and high ids such as `method_id - 0x3002`.",
            "- `0x1858E7200` (`WorldNtfStub::OnCallStub` from dump.cs RVA `0x58E7200`): `analyze_function` reports a 73-case switch at `0x1858E820B` / jump `0x1858E8231`.",
            "- Native dispatch cases inspected:",
            *inspected_lines,
            "",
            "## Source coverage",
            "",
            f"- Lua WorldProxy constants recovered: {len(proxy_lua)}.",
            f"- Lua WorldNtf constants recovered: {len(ntf_lua)}. These include non-contiguous/high ids and should be treated as generated Lua-stub evidence, not as proof that every live packet uses the same id space.",
            f"- C# interface candidates recovered: {len(csharp_rows)}.",
            f"- Proto nested message rows recovered: {len(proto_rows)} (`is_method_id=false`).",
            "",
            "## Next verification",
            "",
            "- Continue deriving the full WorldNtf wire-case-to-slot table from `0x1858E7200`, using handler slot immediates and publisher offsets rather than direct C# slot order.",
            "- Do not use the old `method_hint` name as a conclusion; it is now just an alias of `service_body_u32_3_be` for backward compatibility.",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--service-rows", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    lua_rows = []
    lua_rows.extend(extract_world_proxy_lua(WORLD_PROXY_LUA))
    lua_rows.extend(extract_proxy_lua(CHITCHAT_PROXY_LUA, SERVICE_CHITCHAT_PROXY, "ChitChat"))
    lua_rows.extend(
        extract_proxy_lua(
            GRPC_CHARACTOR_PROXY_LUA,
            SERVICE_GRPC_CHARACTOR_PROXY,
            "GrpcCharactor",
        )
    )
    lua_rows.extend(extract_world_ntf_lua(WORLD_NTF_LUA))
    lua_rows.extend(
        extract_service_ntf_lua(CHITCHAT_NTF_LUA, SERVICE_CHITCHAT_NTF, "ChitChatNtf")
    )
    lua_rows.extend(extract_service_ntf_lua(UNION_NTF_LUA, SERVICE_UNION_NTF, "UnionNtf"))
    lua_rows.extend(
        extract_service_ntf_lua(ACE_SDK_NTF_LUA, SERVICE_ACE_SDK_NTF, "AceSdkNtf")
    )
    lua_rows.extend(
        extract_service_ntf_lua(
            GRPC_COMMUNITY_NTF_LUA,
            SERVICE_GRPC_COMMUNITY_NTF,
            "GrpcCommunityNtf",
        )
    )
    lua_rows.extend(
        extract_service_ntf_lua(
            WORLD_LOGIN_NTF_LUA,
            SERVICE_WORLD_LOGIN_NTF,
            "WorldLoginNtf",
        )
    )
    lua_rows.extend(gateway_lua_methods())
    lua_rows = dedupe_rows(lua_rows, ("service_id", "method_id", "method_name"))
    lua_rows.sort(key=lambda r: (r["service"], int(r["method_id"]), r["method_name"]))

    csharp_rows = extract_csharp_interfaces(DUMP_CS)
    proto_rows = []
    proto_rows.extend(extract_proto_nested(WORLD_PROTO, "World"))
    proto_rows.extend(extract_proto_nested(WORLD_NTF_PROTO, "WorldNtf"))

    service_rows = load_service_rows(args.service_rows)
    ida_cases = load_world_ntf_ida_cases(args.out / "world_ntf_ida_dispatch_cases.csv")
    observed, profiles = analyze_observed_rows(service_rows, csharp_rows, lua_rows, ida_cases)

    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    write_csv(out / "lua_method_constants.csv", lua_rows)
    write_csv(out / "lua_string_evidence.csv", lua_rows)
    write_csv(out / "csharp_interface_method_candidates.csv", csharp_rows)
    write_csv(out / "proto_nested_messages.csv", proto_rows)
    write_csv(out / "proto_method_candidates.csv", proto_rows)
    write_csv(out / "observed_u32_3_candidates.csv", observed)
    write_csv(out / "observed_service_profiles.csv", profiles)

    summary = {
        "service_rows": str(args.service_rows),
        "lua_method_constants": len(lua_rows),
        "csharp_interface_candidates": len(csharp_rows),
        "proto_nested_rows_not_method_ids": len(proto_rows),
        "observed_candidates": len(observed),
        "ida_evidence": ida_cases,
        "notes": [
            "protobuf nested order is not a method id",
            "service_body_u32_3_be is field evidence, not a universal method id",
            "0x00113857 u32_3 is sequence/call-id-like in this capture",
        ],
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out / "method_map_findings.md").write_text(
        build_findings(observed, lua_rows, csharp_rows, proto_rows, ida_cases),
        encoding="utf-8",
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
