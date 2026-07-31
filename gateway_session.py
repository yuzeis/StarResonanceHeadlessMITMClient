"""
Star Resonance Gateway 会话处理器

完整处理 Gateway 生命周期:
1. TCP 连接 + 发送登录序列
2. 接收响应（zstd 解压 + type 2 明文帧）
3. 提取 World 服务器地址和 session token
4. 维持长连接（keepalive + ACE 心跳）
5. 支持 RPC 注入
"""

import os
import socket, struct, time, threading, zstandard as zstd
from dataclasses import dataclass, field
from typing import Optional, Callable


# ── 常量 ──
FRAME_TYPE_GATEWAY = 1
FRAME_TYPE_SERVER2  = 2
FRAME_TYPE_SERVER3  = 3
FRAME_TYPE_KEEPALIVE = 4
FRAME_TYPE_ZSTD_HI  = 0x8003
FRAME_TYPE_ZSTD_LO  = 0x8002

SVC_GRPC_CHARACTOR  = 0x4979F6D5
SVC_WORLD_LOGIN_NTF = 0x04A84519
SVC_ACE_SDK_NTF     = 0x49DE34F5
SVC_CHIT_CHAT_NTF   = 0x09D4A768
SVC_UNION_NTF       = 0x1E0EBB49
SVC_ANTI_CHEATING   = 0x00113857

PROXY_SERVICES = {SVC_GRPC_CHARACTOR, 0x4EBFDF38}


# ── Protobuf 工具 ──
def pb_varint(v: int) -> bytes:
    r = bytearray()
    while v > 0x7f:
        r.append((v & 0x7F) | 0x80)
        v >>= 7
    r.append(v & 0x7F)
    return bytes(r) if r else b'\x00'

def pb_read_varint(data: bytes, offset: int) -> tuple[int, int]:
    v = 0; s = 0
    while offset < len(data):
        b = data[offset]; v |= (b & 0x7F) << s; offset += 1; s += 7
        if b < 0x80: return v, offset
    return 0, offset

def pb_field(fn: int, wire_type: int, data: bytes) -> bytes:
    tag = pb_varint((fn << 3) | wire_type)
    if wire_type == 2:  # length-delimited
        return tag + pb_varint(len(data)) + data
    elif wire_type == 0:  # varint
        return tag + data
    return tag + data

def pb_message(fn: int, inner: bytes) -> bytes:
    return pb_field(fn, 2, inner)

def pb_string(fn: int, s: str) -> bytes:
    return pb_field(fn, 2, s.encode())

def pb_int(fn: int, v: int) -> bytes:
    return pb_field(fn, 0, pb_varint(v))


# ── Service Frame 构建 ──
def build_service_frame(service_id: int, method_id: int, 
                         protobuf: bytes = b"", call_id: int = 0,
                         field_2: int = 0) -> bytes:
    parts = [
        struct.pack(">I", 0),           # field_0
        struct.pack(">I", service_id),
        struct.pack(">I", field_2),
        struct.pack(">I", method_id if service_id not in PROXY_SERVICES else call_id),
    ]
    if service_id in PROXY_SERVICES:
        parts.append(struct.pack(">I", method_id))
    parts.append(protobuf)
    return b"".join(parts)

def build_gateway_frame(service_id: int, method_id: int,
                         protobuf: bytes = b"", call_id: int = 0) -> bytes:
    svc = build_service_frame(service_id, method_id, protobuf, call_id)
    return struct.pack(">IH", 6 + len(svc), 1) + svc

def build_keepalive() -> bytes:
    return struct.pack(">IH", 6, 4)


# ── Gateway 会话处理器 ──
@dataclass
class GatewaySession:
    host: str = "153.37.103.47"
    port: int = 5003
    sock: Optional[socket.socket] = None
    call_id: int = 0
    zstd_dctx: object = field(default_factory=zstd.ZstdDecompressor)
    
    # 会话状态
    logged_in: bool = False
    char_selected: bool = False
    world_info: dict = field(default_factory=dict)
    received_frames: list = field(default_factory=list)
    
    # 回调
    on_frame: Optional[Callable] = None
    on_world_info: Optional[Callable] = None
    
    def connect(self) -> bool:
        try:
            self.sock = socket.create_connection((self.host, self.port), timeout=10)
            print(f"[GW] Connected to {self.host}:{self.port}")
            return True
        except OSError as e:
            print(f"[GW] Connection failed: {e}")
            return False
    
    def _next_call_id(self) -> int:
        self.call_id += 1
        return self.call_id
    
    def send_login(self, login_protobuf: bytes) -> None:
        """发送 Login 请求"""
        wire = build_gateway_frame(SVC_GRPC_CHARACTOR, 0x01, login_protobuf, self._next_call_id())
        self._send(wire)
        print(f"[GW] -> Login ({len(wire)}B)")
    
    def send_ace_report(self, seq: int, payload: bytes = b"") -> None:
        """发送 AntiCheatingReporter"""
        wire = build_gateway_frame(SVC_ANTI_CHEATING, seq, payload)
        self._send(wire)
    
    def send_keepalive(self) -> None:
        self._send(build_keepalive())
    
    def send_select_char(self, char_uid: int = 0) -> None:
        """发送 SelectChar"""
        pb = pb_int(1, char_uid) if char_uid else b""
        wire = build_gateway_frame(SVC_GRPC_CHARACTOR, 0x03, pb, self._next_call_id())
        self._send(wire)
        print(f"[GW] -> SelectChar ({len(wire)}B)")
    
    def send_rpc(self, method_id: int, protobuf: bytes = b"") -> None:
        """发送任意 GrpcCharactor RPC"""
        wire = build_gateway_frame(SVC_GRPC_CHARACTOR, method_id, protobuf, self._next_call_id())
        self._send(wire)
        print(f"[GW] -> RPC 0x{method_id:04X} ({len(wire)}B)")
    
    def _send(self, data: bytes) -> None:
        if self.sock:
            self.sock.sendall(data)
    
    def recv_loop(self, timeout: float = 0.5) -> list[dict]:
        """接收并处理所有可用帧"""
        frames = []
        buf = bytearray()
        self.sock.settimeout(timeout)
        
        while True:
            try:
                chunk = self.sock.recv(65536)
                if not chunk: break
                buf.extend(chunk)
            except socket.timeout: break
            except (ConnectionResetError, BrokenPipeError): break
        
        pos = 0
        while pos + 6 <= len(buf):
            total = struct.unpack(">I", buf[pos:pos+4])[0]
            ftype = struct.unpack(">H", buf[pos+4:pos+6])[0]
            if total < 6 or pos + total > len(buf): break
            body = buf[pos+6:pos+total]
            pos += total
            
            info = {"type": ftype, "len": total}
            
            if ftype == FRAME_TYPE_SERVER2 and len(body) >= 16:
                info.update(self._decode_type2(body))
                self._handle_service_frame(info)
            elif ftype in (FRAME_TYPE_ZSTD_HI, FRAME_TYPE_ZSTD_LO) and len(body) >= 13:
                hdr = struct.unpack(">III", body[:12])
                try:
                    dec = self.zstd_dctx.decompress(body[12:], max_output_size=65536)
                    info["hdr"] = hdr
                    info["decompressed_len"] = len(dec)
                    info["svc_frames"] = self._parse_svc_frames(dec)
                    for svc in info["svc_frames"]:
                        self._handle_service_frame(svc)
                except Exception as e:
                    info["zstd_error"] = str(e)
            elif ftype == FRAME_TYPE_SERVER3 and len(body) >= 12:
                info["hdr"] = struct.unpack(">III", body[:12])
            elif ftype == FRAME_TYPE_KEEPALIVE:
                pass
            
            frames.append(info)
            if self.on_frame:
                self.on_frame(info)
        
        self.received_frames.extend(frames)
        return frames
    
    def _decode_type2(self, body: bytes) -> dict:
        f0 = struct.unpack(">I", body[0:4])[0]
        sid = struct.unpack(">I", body[4:8])[0]
        f2 = struct.unpack(">I", body[8:12])[0]
        m3 = struct.unpack(">I", body[12:16])[0]
        hdr_size = 20 if sid in PROXY_SERVICES else 16
        pb = body[hdr_size:]
        return {"service_id": sid, "method": m3, "field_2": f2, "protobuf": pb}
    
    def _parse_svc_frames(self, data: bytes) -> list[dict]:
        """从 zstd 解压数据中解析 service frames"""
        frames = []
        pos = 0
        while pos + 16 <= len(data):
            f0 = struct.unpack(">I", data[pos:pos+4])[0]
            if f0 != 0:
                pos += 1
                continue
            sid = struct.unpack(">I", data[pos+4:pos+8])[0]
            if sid not in (SVC_GRPC_CHARACTOR, SVC_ACE_SDK_NTF, SVC_CHIT_CHAT_NTF,
                           SVC_UNION_NTF, SVC_WORLD_LOGIN_NTF):
                pos += 1
                continue
            f2 = struct.unpack(">I", data[pos+8:pos+12])[0]
            m3 = struct.unpack(">I", data[pos+12:pos+16])[0]
            hdr_size = 20 if sid in PROXY_SERVICES else 16
            pb = data[pos+hdr_size:pos+hdr_size+200]
            frames.append({"service_id": sid, "method": m3, "field_2": f2, "protobuf": pb})
            pos += hdr_size + min(200, len(data)-pos-hdr_size)
        
        return frames
    
    def _handle_service_frame(self, info: dict) -> None:
        sid = info.get("service_id", 0)
        if sid == SVC_WORLD_LOGIN_NTF:
            self._parse_world_ntf(info.get("protobuf", b""))
        elif sid == SVC_GRPC_CHARACTOR and info.get("method") == 0x01:
            self.logged_in = True
    
    def _parse_world_ntf(self, pb: bytes) -> None:
        """解析 NotifyEnterWorld"""
        pos = 0
        while pos < len(pb):
            tag, pos = pb_read_varint(pb, pos)
            if tag == 0: break
            fn = tag >> 3; wt = tag & 7
            if wt == 0:
                _, pos = pb_read_varint(pb, pos)
            elif wt == 2:
                sz, pos = pb_read_varint(pb, pos)
                if sz is None: break
                chunk = pb[pos:pos+sz]; pos += sz
                if fn == 1:  # nested message
                    ap = 0
                    while ap < len(chunk):
                        atag, ap = pb_read_varint(chunk, ap)
                        if atag == 0: break
                        afn = atag >> 3; awt = atag & 7
                        if awt == 2:
                            asz, ap = pb_read_varint(chunk, ap)
                            if asz is None: break
                            ac = chunk[ap:ap+asz]; ap += asz
                            try:
                                s = ac.decode('utf-8', errors='replace')
                                if afn == 1: self.world_info["accountId"] = s
                                elif afn == 2: self.world_info["sessionToken"] = s
                                elif afn == 3: self.world_info["worldHost"] = s
                            except: pass
                        elif awt == 0:
                            av, ap = pb_read_varint(chunk, ap)
                            if afn == 4: self.world_info["worldPort"] = av
                        else: break
            else: break
        
        if self.world_info and self.on_world_info:
            self.on_world_info(self.world_info)
    
    def has_world_info(self) -> bool:
        return "sessionToken" in self.world_info and "worldPort" in self.world_info
    
    def close(self):
        if self.sock:
            self.sock.close()
            self.sock = None


# ── 使用示例 ──
if __name__ == "__main__":
    from login_proto import build_login_request, build_login_message, LoginSdkType, LoginPlatformType

    required_env = ("STAR_OPEN_ID", "STAR_TOKEN")
    missing_env = [name for name in required_env if not os.environ.get(name)]
    if missing_env:
        raise SystemExit(
            f"Missing required environment variables: {', '.join(missing_env)}"
        )
    
    gw = GatewaySession()
    if not gw.connect():
        exit(1)
    
    # 发送 Login
    login_req = build_login_request(
        open_id=os.environ["STAR_OPEN_ID"],
        token=os.environ["STAR_TOKEN"],
        sdk_type=LoginSdkType.WeGame,
    )
    login_msg = build_login_message(login_req)
    gw.send_login(login_msg)
    time.sleep(0.2)
    
    # 发送 keepalive + ACE
    gw.send_keepalive()
    time.sleep(0.1)
    gw.send_ace_report(2, bytes.fromhex("0a00"))
    time.sleep(0.1)
    
    # 接收并处理
    frames = gw.recv_loop(2.0)
    print(f"\nReceived {len(frames)} frames")
    
    if gw.has_world_info():
        print(f"\nWorld Info: {gw.world_info}")
    
    # 发送 SelectChar
    gw.send_ace_report(3)
    time.sleep(0.1)
    gw.send_select_char()
    time.sleep(0.5)
    
    frames = gw.recv_loop(2.0)
    print(f"\nAfter SelectChar: {len(frames)} frames")
    print(f"World Info: {gw.world_info}")
    print(f"Logged in: {gw.logged_in}")
    
    gw.close()
