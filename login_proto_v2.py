"""
Login protobuf 构建器 V2 — 基于 pcap 真实解码结构

GrpcCharactor.Login 的完整 protobuf 结构:
  field 1: LoginRequest (nested message)
    field 19: area_id_token (string, base64)
    field 3:  token (string, 32 hex)
    field 5:  channel_id (varint)
    field 6:  os (varint)
    field 8:  device_info (nested message)
    field 9:  client_version (string)
    field 15: client_resource_version (string)
  field 2:  open_id (string)
  field 4:  sdk_type (varint)
  field 7:  platform_type (varint)
  field 14: pay_ext_data (string, JSON)
  field 22: bound_providers (string)
  field 25: unsafe_sync (varint)
"""

import json
import uuid
import struct as st_mod
from zrpc_codec import encode_varint, encode_varint_field, encode_length_delimited, encode_string_field, encode_message_field


class LoginSdkType:
    Null, Intl, MSdk, WeGame, GLauncher, HaoPlay, Apj, APJSteam, APJEpic, XDG, HaoplaySEA = range(11)

class LoginPlatformType:
    Inner, Tencent, Intl, HaoPlay, Apj, Xd, SoutheastAsia = range(7)
    AiBot = 9999


def _pb_float_field(fn: int, v: float) -> bytes:
    return encode_varint((fn << 3) | 5) + st_mod.pack("<f", v)


def build_device_info(
    client_version: str = "1.2.41038.0",
    system_software: str = "Windows 10  (10.0.19045) 64bit",
    system_hardware: str = "Unknown (INTEL)",
    network: str = "ReachableViaLocalAreaNetwork",
    screen_width: int = 1920,
    screen_height: int = 1080,
    density: float = 120.0,
    cpu_hardware: str = "Intel(R) Xeon(R) CPU E5-2666 v3 @ 2.90GHz",
    memory: int = 16384,
    gl_render: str = "NVIDIA GeForce RTX 4060",
    gl_version: str = "Direct3D 11.0 [level 11.1]",
    device_id: str = "",
) -> bytes:
    if not device_id:
        device_id = str(uuid.uuid4())
    return b"".join([
        encode_string_field(1, client_version),
        encode_string_field(2, system_software),
        encode_string_field(3, system_hardware),
        encode_string_field(5, network),
        encode_varint_field(6, screen_width),
        encode_varint_field(7, screen_height),
        _pb_float_field(8, density),
        encode_string_field(10, cpu_hardware),
        encode_varint_field(11, memory),
        encode_string_field(12, gl_render),
        encode_string_field(13, gl_version),
        encode_string_field(14, device_id),
    ])


def build_login_inner(
    open_id: str,
    token: str,
    area_id_token: str = "",
    channel_id: int = 2,
    os: int = 5,
    client_version: str = "1.2.41038.0",
    client_resource_version: str = "0.0.41038.0",
    device_info: bytes | None = None,
) -> bytes:
    """构建 LoginRequest 内层 protobuf (field 1)"""
    if device_info is None:
        device_info = build_device_info(client_version=client_version)
    
    parts = []
    if area_id_token:
        parts.append(encode_string_field(19, area_id_token))
    parts.extend([
        encode_string_field(3, token),
        encode_varint_field(5, channel_id),
        encode_varint_field(6, os),
        encode_message_field(8, device_info),
        encode_string_field(9, client_version),
        encode_string_field(15, client_resource_version),
    ])
    return b"".join(parts)


def build_login_outer(
    open_id: str,
    token: str,
    area_id_token: str = "",
    sdk_type: int = LoginSdkType.WeGame,
    channel_id: int = 2,
    os: int = 5,
    platform_type: int = LoginPlatformType.Tencent,
    client_version: str = "1.2.41038.0",
    client_resource_version: str = "0.0.41038.0",
    device_info: bytes | None = None,
    pay_ext_data: dict | None = None,
    unsafe_sync: bool = True,
) -> bytes:
    """构建 GrpcCharactor.Login 完整 protobuf"""
    # 内层 LoginRequest
    inner = build_login_inner(
        open_id=open_id,
        token=token,
        area_id_token=area_id_token,
        channel_id=channel_id,
        os=os,
        client_version=client_version,
        client_resource_version=client_resource_version,
        device_info=device_info,
    )
    
    # 外层字段
    parts = [
        encode_message_field(1, inner),  # field 1: LoginRequest
        encode_string_field(2, open_id),  # field 2: openId
        encode_varint_field(4, sdk_type),  # field 4: sdkType
        encode_varint_field(7, platform_type),  # field 7: platformType
    ]
    
    if pay_ext_data:
        parts.append(encode_string_field(14, json.dumps(pay_ext_data, separators=(",", ":"))))
    
    if unsafe_sync:
        parts.append(encode_varint_field(25, 1))
    
    return b"".join(parts)


def build_select_char_request(char_uid: int = 0) -> bytes:
    """构建 SelectCharRequest"""
    if char_uid:
        return encode_varint_field(1, char_uid)
    return b""


# ── pay_ext_data ──

def build_pay_ext_data(open_id: str, token: str, *, pfkey: str) -> dict:
    """构建 payExtData JSON"""
    return {
        "session_type": "itop",
        "pfkey": pfkey,
        "openKey": token,
        "offer_id": "1450314026",
        "pf": f"qq_qq-00000000-android-00000000-qq-1112123139-{open_id}",
        "session_id": "itopid",
    }
