"""
Star Resonance ZRpc 协议帧编解码器 v3

基于 MITM Server (proxy.py) + IDA GameAssembly.dll 逆向的正确协议定义。

ZRpc 外层帧结构:
  [u32 total_length(含自身4字节)] [u16 raw_type] [body]
  其中 raw_type & 0x7FFF = 消息类型, raw_type & 0x8000 = 压缩标志

ZRpc 消息类型 (body 结构取决于类型):
  MSG_REQUEST     = 1  — [u64 svc_uuid] [u32 stub] [u32 call_id] [u32 method_id] [payload]
  MSG_NOTIFY      = 2  — [u64 svc_uuid] [u32 stub] [u32 method_id] [payload]
  MSG_RESPONSE    = 3  — [u32 stub] [u32 call_id] [u32 error_id] [payload]
  MSG_ECHO        = 4  — [payload]
  MSG_FRAMEUP     = 5  — [u32 seq] [inner_frames...]
  MSG_FRAMEDOWN   = 6  — [u32 seq] [inner_frames...]
  MSG_ACK_FRAMEUP = 7  — [u32 seq]
  MSG_ACK_FRAMEDOWN=8  — [u32 seq]
  MSG_REWIND_FRAME= 9  — [u32 seq]
  MSG_TERMINAL    = 14

压缩: raw_type & 0x8000 时，body 为 zstd 压缩数据
"""

from __future__ import annotations

import struct
import zstandard as zstd
from dataclasses import dataclass, field
from typing import Optional

# ── ZRpc 消息类型 ──
MSG_REQUEST      = 1
MSG_NOTIFY       = 2
MSG_RESPONSE     = 3
MSG_ECHO         = 4
MSG_FRAMEUP      = 5
MSG_FRAMEDOWN    = 6
MSG_ACK_FRAMEUP  = 7
MSG_ACK_FRAMEDOWN= 8
MSG_REWIND_FRAME = 9
MSG_TERMINAL     = 14

COMPRESS_FLAG = 0x8000
ZSTD_MAGIC = b"\x28\xB5\x2F\xFD"

MSG_TYPE_NAMES: dict[int, str] = {
    MSG_REQUEST:      "Request",
    MSG_NOTIFY:       "Notify",
    MSG_RESPONSE:     "Response",
    MSG_ECHO:         "Echo",
    MSG_FRAMEUP:      "FrameUp",
    MSG_FRAMEDOWN:    "FrameDown",
    MSG_ACK_FRAMEUP:  "AckFrameUp",
    MSG_ACK_FRAMEDOWN:"AckFrameDown",
    MSG_REWIND_FRAME: "RewindFrame",
    MSG_TERMINAL:     "Terminal",
}

# ── 服务 UUID (完整的 u64，高位通常为 0) ──
SVC_WORLD_PROXY        = 0x0626AD66   # 103198054
SVC_WORLD_NTF          = 0x63335342   # 1664308034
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

# 消息头大小 (不含 6 字节外层 [u32 len][u16 type])
HEADER_SIZE: dict[int, int] = {
    MSG_REQUEST:   20,  # u64 svc + u32 stub + u32 call_id + u32 method_id
    MSG_NOTIFY:    16,  # u64 svc + u32 stub + u32 method_id
    MSG_RESPONSE:  12,  # u32 stub + u32 call_id + u32 error_id
    MSG_ECHO:       0,
    MSG_FRAMEUP:    4,  # u32 seq
    MSG_FRAMEDOWN:  4,  # u32 seq
    MSG_ACK_FRAMEUP: 4,
    MSG_ACK_FRAMEDOWN: 4,
    MSG_REWIND_FRAME: 4,
    MSG_TERMINAL:   0,
}

MAX_PACKET_SIZE = 0x1000000  # 16MB

# ── zstd 解压器 (线程局部) ──
import threading
_local = threading.local()

def _get_dctx() -> zstd.ZstdDecompressor:
    try:
        return _local.dctx
    except AttributeError:
        _local.dctx = zstd.ZstdDecompressor()
        return _local.dctx

def zstd_decompress(data: bytes, max_size: int = 64*1024*1024) -> Optional[bytes]:
    """解压 zstd 数据"""
    if not data or len(data) < 4:
        return None
    if data[:4] != ZSTD_MAGIC:
        magic_pos = data.find(ZSTD_MAGIC, 0, 16)
        if magic_pos <= 0:
            return None
        data = data[magic_pos:]
    try:
        return _get_dctx().decompress(data, max_output_size=max_size)
    except Exception:
        return None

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
    return tag + encode_varint(len(data)) + data

def encode_varint_field(field_num: int, value: int) -> bytes:
    tag = encode_varint((field_num << 3) | 0)
    return tag + encode_varint(value)

def encode_string_field(field_num: int, s: str) -> bytes:
    return encode_length_delimited(field_num, s.encode())

def encode_message_field(field_num: int, inner: bytes) -> bytes:
    return encode_length_delimited(field_num, inner)


# ── 帧结构 ──

@dataclass
class ZRpcFrame:
    """解析后的 ZRpc 帧"""
    raw_type: int           # 原始 type (含压缩标志)
    message_type: int       # 纯消息类型 (0x7FFF mask)
    compressed: bool
    total_length: int       # 外层总长
    body: bytes             # 原始 body (可能压缩)
    payload: bytes          # 解压后的 payload

    # 消息头字段
    service_uuid: int = 0
    stub_id: int = 0
    call_id: int = 0
    method_id: int = 0
    error_id: int = 0
    sequence_id: int = 0    # FrameUp/FrameDown/Ack 的 seq

    @classmethod
    def decode(cls, data: bytes, offset: int = 0) -> tuple[Optional[ZRpcFrame], int]:
        """解码单个 ZRpc 帧，返回 (frame, new_offset)"""
        pos = offset
        if pos + 6 > len(data):
            return None, offset

        total_len = struct.unpack(">I", data[pos:pos+4])[0]
        raw_type = struct.unpack(">H", data[pos+4:pos+6])[0]

        if total_len < 6 or pos + total_len > len(data):
            return None, offset

        compressed = bool(raw_type & COMPRESS_FLAG)
        message_type = raw_type & 0x7FFF
        body = data[pos+6:pos+total_len]
        new_pos = pos + total_len

        # 解压
        if compressed:
            payload = zstd_decompress(body) or b""
        else:
            payload = body

        frame = cls(
            raw_type=raw_type,
            message_type=message_type,
            compressed=compressed,
            total_length=total_len,
            body=body,
            payload=payload,
        )

        # 解析消息头
        frame._parse_header(payload if message_type not in (MSG_FRAMEUP, MSG_FRAMEDOWN) else body)

        return frame, new_pos

    def _parse_header(self, data: bytes) -> None:
        """解析消息头字段"""
        mt = self.message_type
        pos = 0

        if mt == MSG_REQUEST:
            if len(data) >= 20:
                self.service_uuid = struct.unpack(">Q", data[0:8])[0]
                self.stub_id = struct.unpack(">I", data[8:12])[0]
                self.call_id = struct.unpack(">I", data[12:16])[0]
                self.method_id = struct.unpack(">I", data[16:20])[0]
                # payload 是 20 字节之后的数据
                self.payload = data[20:]
        elif mt == MSG_NOTIFY:
            if len(data) >= 16:
                self.service_uuid = struct.unpack(">Q", data[0:8])[0]
                self.stub_id = struct.unpack(">I", data[8:12])[0]
                self.method_id = struct.unpack(">I", data[12:16])[0]
                self.payload = data[16:]
        elif mt == MSG_RESPONSE:
            if len(data) >= 12:
                self.stub_id = struct.unpack(">I", data[0:4])[0]
                self.call_id = struct.unpack(">I", data[4:8])[0]
                self.error_id = struct.unpack(">I", data[8:12])[0]
                self.payload = data[12:]
        elif mt in (MSG_FRAMEUP, MSG_FRAMEDOWN, MSG_ACK_FRAMEUP, MSG_ACK_FRAMEDOWN, MSG_REWIND_FRAME):
            if len(data) >= 4:
                self.sequence_id = struct.unpack(">I", data[0:4])[0]
                # FrameUp/FrameDown 的 body 中含嵌套帧
                self.payload = data[4:] if mt in (MSG_FRAMEUP, MSG_FRAMEDOWN) else b""
        elif mt == MSG_ECHO:
            self.payload = data

    @property
    def type_name(self) -> str:
        name = MSG_TYPE_NAMES.get(self.message_type, f"Type{self.message_type}")
        if self.compressed:
            return f"{name}(zstd)"
        return name

    @property
    def service_name(self) -> str:
        return SERVICE_NAMES.get(self.service_uuid & 0xFFFFFFFF, f"0x{self.service_uuid:016X}")

    def describe(self) -> str:
        parts = [f"ZRpcFrame({self.type_name})"]
        if self.service_uuid:
            parts.append(f"svc={self.service_name}")
        if self.method_id:
            parts.append(f"method=0x{self.method_id:04X}")
        if self.call_id:
            parts.append(f"call_id={self.call_id}")
        if self.sequence_id:
            parts.append(f"seq={self.sequence_id}")
        parts.append(f"payload={len(self.payload)}B")
        return " ".join(parts)

    def inner_frames(self) -> list[ZRpcFrame]:
        """解析 FrameUp/FrameDown 中的嵌套帧"""
        if self.message_type not in (MSG_FRAMEUP, MSG_FRAMEDOWN):
            return []
        frames: list[ZRpcFrame] = []
        pos = 4  # skip seq
        data = self.body
        while pos + 6 <= len(data):
            frame, new_pos = ZRpcFrame.decode(data, pos)
            if frame is None:
                break
            frames.append(frame)
            pos = new_pos
        return frames


# ── 帧构建 ──

_U32 = struct.Struct(">I")

def _build_zrpc_packet(message_type: int, body: bytes) -> bytes:
    """构建外层 ZRpc 帧"""
    total = 6 + len(body)
    if total > MAX_PACKET_SIZE:
        raise ValueError(f"packet too large: {total} bytes")
    return _U32.pack(total) + message_type.to_bytes(2, "big") + body

def build_request(
    service_uuid: int,
    method_id: int,
    payload: bytes = b"",
    stub_id: int = 0,
    call_id: int = 0,
) -> bytes:
    """构建 MSG_REQUEST 帧"""
    body = (
        service_uuid.to_bytes(8, "big")
        + stub_id.to_bytes(4, "big")
        + call_id.to_bytes(4, "big")
        + method_id.to_bytes(4, "big")
        + payload
    )
    return _build_zrpc_packet(MSG_REQUEST, body)

def build_notify(
    service_uuid: int,
    method_id: int,
    payload: bytes = b"",
    stub_id: int = 0,
) -> bytes:
    """构建 MSG_NOTIFY 帧"""
    body = (
        service_uuid.to_bytes(8, "big")
        + stub_id.to_bytes(4, "big")
        + method_id.to_bytes(4, "big")
        + payload
    )
    return _build_zrpc_packet(MSG_NOTIFY, body)

def build_keepalive() -> bytes:
    """构建 MSG_ECHO (心跳) 帧"""
    return _build_zrpc_packet(MSG_ECHO, b"")

def build_frameup(seq: int, inner_frames: list[bytes]) -> bytes:
    """构建 MSG_FRAMEUP 帧 (含嵌套帧)"""
    body = _U32.pack(seq) + b"".join(inner_frames)
    return _build_zrpc_packet(MSG_FRAMEUP, body)


# ── 流解析器 ──

class StreamParser:
    """从 TCP 流中提取 ZRpc 帧"""

    def __init__(self):
        self.buf = bytearray()

    def feed(self, data: bytes) -> list[ZRpcFrame]:
        """喂入数据，返回解析到的帧列表"""
        self.buf.extend(data)
        frames: list[ZRpcFrame] = []
        pos = 0

        while pos + 6 <= len(self.buf):
            total_len = struct.unpack(">I", self.buf[pos:pos+4])[0]
            if total_len < 6 or total_len > MAX_PACKET_SIZE:
                # 无效帧，尝试跳过
                pos += 1
                continue
            if pos + total_len > len(self.buf):
                break  # 数据不完整

            frame, _ = ZRpcFrame.decode(bytes(self.buf), pos)
            if frame is not None:
                frames.append(frame)
            pos += total_len

        # 清理已消费数据
        if pos > 0:
            del self.buf[:pos]

        return frames

    def reset(self) -> None:
        self.buf.clear()
