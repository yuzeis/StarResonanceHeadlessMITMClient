"""
zstd 压缩帧编解码扩展

0x8002/0x8003 帧格式: [12B ServerCtl3 header] + [zstd compressed payload]
type 2 帧格式: 直接包含明文 service frame
"""

import struct
import zstandard as zstd

_ZSTD_CTX = None

def _get_dctx():
    global _ZSTD_CTX
    if _ZSTD_CTX is None:
        _ZSTD_CTX = zstd.ZstdDecompressor()
    return _ZSTD_CTX

def _get_cctx():
    return zstd.ZstdCompressor(level=3)


def decode_zstd_frame(body: bytes) -> tuple[tuple[int,int,int], bytes]:
    """
    解码 0x8002/0x8003 帧 body
    返回: (server_ctl3_header, decompressed_payload)
    """
    if len(body) < 13:
        raise ValueError("zstd frame body too short")
    hdr = struct.unpack(">III", body[:12])
    decompressed = _get_dctx().decompress(body[12:], max_output_size=65536)
    return hdr, decompressed


def encode_zstd_frame(seq: int, payload: bytes, frame_type: int = 0x8003) -> bytes:
    """
    编码 zstd 帧
    frame_type: 0x8002 or 0x8003
    """
    compressed = _get_cctx().compress(payload)
    header = struct.pack(">III", 0, seq, 0)
    return header + compressed


def decode_type2_frame(body: bytes) -> dict | None:
    """
    解码 type 2 帧 body（直接包含 service frame）
    返回: {'service_id': ..., 'method': ..., 'protobuf': ...} 或 None
    """
    if len(body) < 16:
        return None
    f0 = struct.unpack(">I", body[0:4])[0]
    sid = struct.unpack(">I", body[4:8])[0]
    f2 = struct.unpack(">I", body[8:12])[0]
    m3 = struct.unpack(">I", body[12:16])[0]
    pb = body[16:]
    return {'field_0': f0, 'service_id': sid, 'field_2': f2, 'method': m3, 'protobuf': pb}
