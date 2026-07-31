"""
Login protobuf 构建器 — 基于从 pcap 解码的真实结构

用法:
  from login_proto import build_login_request, build_select_char_request
"""

from zrpc_codec import encode_varint, encode_varint_field, encode_length_delimited


# ── 枚举 ──

class LoginSdkType:
    Null = 0
    Intl = 1
    MSdk = 2
    WeGame = 3
    GLauncher = 4
    HaoPlay = 5
    Apj = 6
    APJSteam = 7
    APJEpic = 8
    XDG = 9
    HaoplaySEA = 10


class LoginPlatformType:
    Inner = 0
    Tencent = 1
    Intl = 2
    HaoPlay = 3
    Apj = 4
    Xd = 5
    SoutheastAsia = 6
    AiBot = 9999


# ── DeviceInfo ──

def build_device_info(
    client_version: str = "1.2.41038.0",
    system_software: str = "Windows 10  (10.0.19045) 64bit",
    system_hardware: str = "Unknown (INTEL)",
    network: str = "ReachableViaLocalAreaNetwork",
    screen_width: int = 1920,
    screen_height: int = 1080,
    density: float = 120.0,
    cpu_hardware: str = "Intel(R) Core(TM) i7",
    memory: int = 16384,
    gl_render: str = "NVIDIA GeForce RTX 4060",
    gl_version: str = "Direct3D 11.0 [level 11.1]",
    device_id: str = "",
) -> bytes:
    """构建 DeviceInfo protobuf message"""
    import uuid
    if not device_id:
        device_id = str(uuid.uuid4())
    
    # density needs 32-bit float encoding
    import struct as st
    
    parts = [
        encode_length_delimited(1, client_version.encode()),
        encode_length_delimited(2, system_software.encode()),
        encode_length_delimited(3, system_hardware.encode()),
        encode_length_delimited(5, network.encode()),
        encode_varint_field(6, screen_width),
        encode_varint_field(7, screen_height),
        # field 8 density: fixed32
        encode_varint((8 << 3) | 5) + st.pack('<f', density),
        encode_length_delimited(10, cpu_hardware.encode()),
        encode_varint_field(11, memory),
        encode_length_delimited(12, gl_render.encode()),
        encode_length_delimited(13, gl_version.encode()),
        encode_length_delimited(14, device_id.encode()),
    ]
    return b"".join(parts)


# ── LoginRequest ──

def build_login_request(
    open_id: str,
    token: str,
    sdk_type: int = LoginSdkType.WeGame,
    channel_id: int = 2,
    os: int = 5,
    platform_type: int = LoginPlatformType.Tencent,
    client_version: str = "1.2.41038.0",
    client_resource_version: str = "0.0.41038.0",
    area_id: int = 0,
    device_info: bytes | None = None,
    pay_ext_data: str = "",
    language: int = 0,
    is_cloud_game: bool = False,
    unsafe_sync: bool = True,
) -> bytes:
    """构建 LoginRequest protobuf message"""
    if device_info is None:
        device_info = build_device_info(client_version=client_version)
    
    parts = [
        encode_length_delimited(2, open_id.encode()),
        encode_length_delimited(3, token.encode()),
        encode_varint_field(4, sdk_type),
        encode_varint_field(5, channel_id),
        encode_varint_field(6, os),
        encode_varint_field(7, platform_type),
        encode_length_delimited(8, device_info),
        encode_length_delimited(9, client_version.encode()),
        encode_length_delimited(15, client_resource_version.encode()),
    ]
    if area_id:
        parts.append(encode_varint_field(12, area_id))
    if pay_ext_data:
        parts.append(encode_length_delimited(14, pay_ext_data.encode()))
    if language:
        parts.append(encode_varint_field(23, language))
    if is_cloud_game:
        parts.append(encode_varint_field(20, 1))
    if unsafe_sync:
        parts.append(encode_varint_field(25, 1))
    
    return b"".join(parts)


def build_login_message(login_req: bytes) -> bytes:
    """将 LoginRequest 包装为 GrpcCharactor.Login protobuf"""
    return encode_length_delimited(1, login_req)


# ── SelectCharRequest ──

def build_select_char_request(char_uid: int) -> bytes:
    """构建 SelectCharRequest — 需要从 proto 确认字段结构"""
    # 根据 pcap 数据，SelectChar 的 protobuf 很简单
    # 先尝试常见结构：field 1 = char_uid (varint)
    return encode_varint_field(1, char_uid)


def build_select_char_message(select_req: bytes) -> bytes:
    """包装为 GrpcCharactor.SelectChar protobuf"""
    return encode_length_delimited(1, select_req)
