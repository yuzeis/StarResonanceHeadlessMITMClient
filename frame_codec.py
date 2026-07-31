"""
Star Resonance 协议帧编解码器 v2

支持:
- 外层帧编解码 (type 1/2/3/4/5/6/8/0x8003)
- Service frame 编解码 (含 proxy 扩展 u32_4)
- Type 5/6 inner frame 子帧编解码
- Protobuf varint 基本读写
- AntiCheatingReporter 帧构建
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional


# ── 服务 ID 常量 ──
SVC_WORLD_PROXY       = 0x0626AD66
SVC_WORLD_NTF         = 0x63335342
SVC_GRPC_CHARACTOR     = 0x4979F6D5
SVC_CHIT_CHAT          = 0x4EBFDF38
SVC_ANTI_CHEATING      = 0x00113857
SVC_WORLD_LOGIN_NTF    = 0x04A84519
SVC_CHIT_CHAT_NTF      = 0x09D4A768
SVC_UNION_NTF          = 0x1E0EBB49
SVC_ACE_SDK_NTF        = 0x49DE34F5
SVC_GRPC_COMMUNITY_NTF = 0x56A39CA5
SVC_PATH_FINDING       = 0x6E6B6AFC
SVC_COMMUNITY_PROXY    = 0x70A15F69

# Proxy 类型服务 (u32_3=call-id, u32_4=method_id)
PROXY_SERVICES = {SVC_GRPC_CHARACTOR, SVC_CHIT_CHAT}

# 帧类型
FRAME_TYPE_GATEWAY_CTRL  = 1
FRAME_TYPE_SERVER_CTL_2  = 2
FRAME_TYPE_SERVER_CTL_3  = 3
FRAME_TYPE_KEEPALIVE     = 4
FRAME_TYPE_WORLD_C2S     = 5
FRAME_TYPE_WORLD_S2C     = 6
FRAME_TYPE_ACK           = 8
FRAME_TYPE_HELLO         = 0x8003   # 服务器问候/密钥交换

FRAME_TYPE_NAMES: dict[int, str] = {
    1: "Gateway",
    2: "ServerCtl2",
    3: "ServerCtl3",
    4: "Keepalive",
    5: "World(c2s)",
    6: "World(s2c)",
    8: "Ack",
    0x8003: "Hello/KeyExchange",
}

# 服务名称映射
SERVICE_NAMES: dict[int, str] = {
    SVC_WORLD_PROXY:        "WorldProxy",
    SVC_WORLD_NTF:          "WorldNtf",
    SVC_GRPC_CHARACTOR:     "GrpcCharactorProxy",
    SVC_CHIT_CHAT:          "ChitChatProxy",
    SVC_ANTI_CHEATING:      "AntiCheatingReporter",
    SVC_WORLD_LOGIN_NTF:    "WorldLoginNtf",
    SVC_CHIT_CHAT_NTF:      "ChitChatNtf",
    SVC_UNION_NTF:          "UnionNtf",
    SVC_ACE_SDK_NTF:        "AceSdkNtf",
    SVC_GRPC_COMMUNITY_NTF: "GrpcCommunityNtf",
    SVC_PATH_FINDING:       "PathFindingProxy",
    SVC_COMMUNITY_PROXY:    "CommunityProxy",
}


# ── Protobuf varint 工具 ──

def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("varint must be non-negative")
    result = bytearray()
    while value > 0x7F:
        result.append((value & 0x7F) | 0x80)
        value >>= 7
    result.append(value & 0x7F)
    return bytes(result) if result else b"\x00"


def decode_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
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
    return 0, pos


def encode_length_delimited(field_num: int, data: bytes) -> bytes:
    tag = encode_varint((field_num << 3) | 2)
    length = encode_varint(len(data))
    return tag + length + data


def encode_varint_field(field_num: int, value: int) -> bytes:
    tag = encode_varint((field_num << 3) | 0)
    return tag + encode_varint(value)


# ── 帧结构 ──

@dataclass
class ServiceFrame:
    """单个 service frame"""
    service_id: int
    method_id: int          # u32_3
    method_id_2: int = 0    # u32_4 (仅 proxy 服务)
    field_0: int = 0
    field_2: int = 0
    protobuf_body: bytes = b""

    @property
    def effective_method_id(self) -> int:
        if self.service_id in PROXY_SERVICES:
            return self.method_id_2
        return self.method_id

    def encode(self) -> bytes:
        parts = [
            struct.pack(">I", self.field_0),
            struct.pack(">I", self.service_id),
            struct.pack(">I", self.field_2),
            struct.pack(">I", self.method_id),
        ]
        if self.service_id in PROXY_SERVICES:
            parts.append(struct.pack(">I", self.method_id_2))
        parts.append(self.protobuf_body)
        return b"".join(parts)

    def header_size(self) -> int:
        return 20 if self.service_id in PROXY_SERVICES else 16

    @classmethod
    def decode(cls, data: bytes, offset: int = 0) -> tuple[ServiceFrame, int]:
        pos = offset
        if pos + 16 > len(data):
            raise ValueError(f"service frame too short at {offset}")
        field_0    = struct.unpack(">I", data[pos:pos+4])[0];   pos += 4
        service_id = struct.unpack(">I", data[pos:pos+4])[0];   pos += 4
        field_2    = struct.unpack(">I", data[pos:pos+4])[0];   pos += 4
        method_id  = struct.unpack(">I", data[pos:pos+4])[0];   pos += 4
        method_id_2 = 0
        if service_id in PROXY_SERVICES and pos + 4 <= len(data):
            method_id_2 = struct.unpack(">I", data[pos:pos+4])[0]
            pos += 4
        protobuf_body = data[pos:]
        return cls(
            service_id=service_id, method_id=method_id,
            method_id_2=method_id_2, field_0=field_0, field_2=field_2,
            protobuf_body=protobuf_body,
        ), pos

    def describe(self) -> str:
        svc_name = SERVICE_NAMES.get(self.service_id, f"0x{self.service_id:08X}")
        mid = self.effective_method_id
        extra = f" call_id={self.method_id}" if self.service_id in PROXY_SERVICES else ""
        return (
            f"ServiceFrame(svc={svc_name}, method=0x{mid:04X}, "
            f"f0={self.field_0}, f2={self.field_2}, "
            f"pb={len(self.protobuf_body)}B{extra})"
        )


@dataclass
class OuterFrame:
    """外层帧"""
    frame_type: int
    body: bytes
    total_length: int = 0

    def encode(self) -> bytes:
        body = self.body
        total = 6 + len(body)
        return struct.pack(">IH", total, self.frame_type) + body

    @classmethod
    def decode(cls, data: bytes, offset: int = 0) -> tuple[OuterFrame, int]:
        if offset + 6 > len(data):
            raise ValueError("data too short")
        total_len  = struct.unpack(">I", data[offset:offset+4])[0]
        frame_type = struct.unpack(">H", data[offset+4:offset+6])[0]
        if total_len < 6 or offset + total_len > len(data):
            raise ValueError(f"invalid frame len={total_len}")
        body = data[offset+6:offset+total_len]
        return cls(frame_type=frame_type, body=body, total_length=total_len), offset + total_len

    @property
    def type_name(self) -> str:
        return FRAME_TYPE_NAMES.get(self.frame_type, f"type{self.frame_type}")


# ── AntiCheatingReporter 帧 ──

def build_ace_report(seq: int, payload: bytes = b"") -> bytes:
    """构建 AntiCheatingReporter 帧（type 1）"""
    sf = ServiceFrame(
        service_id=SVC_ANTI_CHEATING,
        method_id=seq,      # ACE uses u32_3 as sequence
        protobuf_body=payload,
    )
    return OuterFrame(frame_type=FRAME_TYPE_GATEWAY_CTRL, body=sf.encode()).encode()


# ── Type 5/6 帧（World 帧） ──

@dataclass
class WorldFrame:
    frame_type: int
    outer_seq: int
    service_frames: list[ServiceFrame] = field(default_factory=list)

    def encode(self) -> bytes:
        inner_bodies = bytearray()
        for sf in self.service_frames:
            sf_bytes = sf.encode()
            inner_len = 6 + len(sf_bytes)
            inner_bodies.extend(struct.pack(">IH", inner_len, 1))
            inner_bodies.extend(sf_bytes)
        body = struct.pack(">I", self.outer_seq) + bytes(inner_bodies)
        return OuterFrame(frame_type=self.frame_type, body=body).encode()

    @classmethod
    def decode_body(cls, body: bytes) -> WorldFrame:
        if len(body) < 4:
            raise ValueError("world frame body too short")
        outer_seq = struct.unpack(">I", body[0:4])[0]
        pos = 4
        service_frames = []
        while pos + 6 <= len(body):
            inner_len  = struct.unpack(">I", body[pos:pos+4])[0]
            inner_type = struct.unpack(">H", body[pos+4:pos+6])[0]
            if inner_len < 6 or pos + inner_len > len(body):
                break
            inner_body = body[pos+6:pos+inner_len]
            try:
                sf, _ = ServiceFrame.decode(inner_body)
                service_frames.append(sf)
            except ValueError:
                pass
            pos += inner_len
        return WorldFrame(frame_type=0, outer_seq=outer_seq, service_frames=service_frames)


# ── Type 1 帧（Gateway 控制帧） ──

@dataclass
class GatewayFrame:
    service_frames: list[ServiceFrame] = field(default_factory=list)

    def encode(self) -> bytes:
        body = bytearray()
        for sf in self.service_frames:
            body.extend(sf.encode())
        return OuterFrame(frame_type=FRAME_TYPE_GATEWAY_CTRL, body=bytes(body)).encode()

    @classmethod
    def decode_body(cls, body: bytes) -> GatewayFrame:
        service_frames = []
        pos = 0
        # Decode consecutive service frames until exhausted
        while pos + 16 <= len(body):
            try:
                sf, new_pos = ServiceFrame.decode(body, pos)
                service_frames.append(sf)
                hdr_size = sf.header_size()
                # Can't know exact protobuf length, so read one frame and stop
                # unless it's a known zero-payload frame
                if len(sf.protobuf_body) == 0:
                    pos = pos + hdr_size
                    # Check if next bytes look like a service frame
                    if pos + 4 <= len(body):
                        next_word = struct.unpack(">I", body[pos:pos+4])[0]
                        if next_word == 0:
                            continue  # likely another service frame
                break
            except ValueError:
                break
        return cls(service_frames=service_frames)


# ── 便捷构造函数 ──

def build_world_request(
    service_id: int, method_id: int,
    protobuf_body: bytes = b"", outer_seq: int = 1, field_2: int = 1,
) -> bytes:
    sf = ServiceFrame(service_id=service_id, method_id=method_id,
                      field_2=field_2, protobuf_body=protobuf_body)
    wf = WorldFrame(frame_type=FRAME_TYPE_WORLD_C2S, outer_seq=outer_seq, service_frames=[sf])
    return wf.encode()


def build_world_response(
    service_id: int, method_id: int,
    protobuf_body: bytes = b"", outer_seq: int = 1, field_2: int = 0,
) -> bytes:
    sf = ServiceFrame(service_id=service_id, method_id=method_id,
                      field_2=field_2, protobuf_body=protobuf_body)
    wf = WorldFrame(frame_type=FRAME_TYPE_WORLD_S2C, outer_seq=outer_seq, service_frames=[sf])
    return wf.encode()


def build_gateway_request(
    service_id: int, method_id: int,
    protobuf_body: bytes = b"", method_id_2: int = 0,
) -> bytes:
    sf = ServiceFrame(service_id=service_id, method_id=method_id,
                      method_id_2=method_id_2, protobuf_body=protobuf_body)
    gf = GatewayFrame(service_frames=[sf])
    return gf.encode()


def build_keepalive() -> bytes:
    """构建 type 4 keepalive 帧"""
    return OuterFrame(frame_type=FRAME_TYPE_KEEPALIVE, body=b"").encode()


def decode_stream(data: bytes) -> list[OuterFrame]:
    frames = []
    offset = 0
    while offset + 6 <= len(data):
        try:
            frame, offset = OuterFrame.decode(data, offset)
            frames.append(frame)
        except ValueError:
            break
    return frames
