"""
Star Resonance Gateway 会话处理器 v2

基于正确的 ZRpc 协议 (IDA GameAssembly.dll 逆向) 重写。
使用 zrpc_codec.py 的正确帧类型定义。

Gateway 登录流程:
1. TCP 连接 153.37.103.47:5003
2. 发送 Login (GrpcCharactorProxy method=0x01)
3. 接收服务器响应 (zstd 压缩的 Response)
4. 解析 NotifyEnterWorld 获取 World 服务器信息
5. 发送 SelectChar (method=0x03)
6. 维持心跳
"""

from __future__ import annotations

import os
import socket
import struct
import time
import threading
from dataclasses import dataclass, field
from typing import Optional, Callable

from zrpc_codec import (
    MSG_REQUEST, MSG_NOTIFY, MSG_RESPONSE, MSG_ECHO,
    MSG_FRAMEUP, MSG_FRAMEDOWN,
    COMPRESS_FLAG,
    SVC_GRPC_CHARACTOR, SVC_ANTI_CHEATING,
    SVC_WORLD_LOGIN_NTF, SVC_ACE_SDK_NTF,
    ZRpcFrame, StreamParser,
    build_request, build_notify, build_keepalive,
    zstd_decompress, decode_varint,
)


@dataclass
class WorldInfo:
    """从 NotifyEnterWorld 中提取的 World 连接信息"""
    account_id: str = ""
    session_token: str = ""
    world_host: str = ""
    world_port: int = 0

    def is_valid(self) -> bool:
        return bool(self.session_token and self.world_port > 0)


@dataclass
class GatewaySession:
    """Gateway 会话管理器"""

    host: str = "153.37.103.47"
    port: int = 5003
    sock: Optional[socket.socket] = None
    call_id: int = 0

    # 状态
    connected: bool = False
    logged_in: bool = False
    char_selected: bool = False
    session_token: str = ""
    world_info: WorldInfo = field(default_factory=WorldInfo)

    # 回调
    on_world_info: Optional[Callable[[WorldInfo], None]] = None
    on_frame: Optional[Callable[[ZRpcFrame], None]] = None

    # 解析器
    _parser: StreamParser = field(default_factory=StreamParser)
    _recv_buf: bytearray = field(default_factory=bytearray)

    # ── 连接 ──

    def connect(self, timeout: float = 10.0) -> bool:
        """连接到 Gateway 服务器"""
        try:
            self.sock = socket.create_connection((self.host, self.port), timeout=timeout)
            self.sock.settimeout(timeout)
            self.connected = True
            print(f"[GW] Connected to {self.host}:{self.port}")
            return True
        except OSError as e:
            print(f"[GW] Connection failed: {e}")
            return False

    # ── 发送 ──

    def _next_call_id(self) -> int:
        self.call_id += 1
        return self.call_id

    def _send(self, data: bytes) -> None:
        if self.sock:
            try:
                self.sock.sendall(data)
            except OSError as e:
                print(f"[GW] Send failed: {e}")

    def send_request(
        self,
        service_uuid: int,
        method_id: int,
        payload: bytes = b"",
    ) -> int:
        """发送 Request 帧，返回 call_id"""
        cid = self._next_call_id()
        wire = build_request(service_uuid, method_id, payload, call_id=cid)
        self._send(wire)
        name = {0x01: "Login", 0x03: "SelectChar"}.get(method_id, f"0x{method_id:04X}")
        print(f"[GW] -> {name} (call_id={cid}, {len(wire)}B)")
        return cid

    def send_login(self, login_payload: bytes) -> int:
        """发送 Login 请求 (GrpcCharactorProxy method=0x01)"""
        return self.send_request(SVC_GRPC_CHARACTOR, 0x01, login_payload)

    def send_select_char(self, char_uid: int = 0) -> int:
        """发送选角请求 (GrpcCharactorProxy method=0x03)"""
        if char_uid:
            from zrpc_codec import encode_varint_field
            payload = encode_varint_field(1, char_uid)
        else:
            payload = b""
        return self.send_request(SVC_GRPC_CHARACTOR, 0x03, payload)

    def send_ace_report(self, seq: int) -> None:
        """发送 AntiCheatingReporter"""
        wire = build_request(SVC_ANTI_CHEATING, seq)
        self._send(wire)
        print(f"[GW] -> ACE seq={seq}")

    def send_keepalive(self) -> None:
        """发送心跳"""
        self._send(build_keepalive())

    def send_notify(self, service_uuid: int, method_id: int, payload: bytes = b"") -> None:
        """发送 Notify 帧"""
        wire = build_notify(service_uuid, method_id, payload)
        self._send(wire)

    # ── 接收 ──

    def recv_frames(self, timeout: float = 2.0) -> list[ZRpcFrame]:
        """接收 ZRpc 帧"""
        if not self.sock:
            return []

        frames: list[ZRpcFrame] = []
        self.sock.settimeout(timeout)

        try:
            while True:
                try:
                    chunk = self.sock.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break

                parsed = self._parser.feed(chunk)
                frames.extend(parsed)

                for frame in parsed:
                    if self.on_frame:
                        self.on_frame(frame)

        except (ConnectionResetError, BrokenPipeError, OSError) as e:
            print(f"[GW] Recv error: {e}")

        self.sock.settimeout(10.0)  # restore default
        return frames

    def recv_until_world_info(self, timeout: float = 5.0) -> list[ZRpcFrame]:
        """持续接收直到收到 World 信息"""
        all_frames: list[ZRpcFrame] = []
        start = time.time()

        while time.time() - start < timeout:
            frames = self.recv_frames(timeout=1.0)
            all_frames.extend(frames)

            for frame in frames:
                self._process_frame(frame)

            if self.world_info.is_valid():
                break

        return all_frames

    # ── 帧处理 ──

    def _process_frame(self, frame: ZRpcFrame) -> None:
        """处理单个 ZRpc 帧，提取关键信息"""
        # 检查 Notify 类型
        if frame.message_type == MSG_NOTIFY:
            svc_low = frame.service_uuid & 0xFFFFFFFF
            if svc_low == SVC_WORLD_LOGIN_NTF:
                self._parse_world_ntf(frame.payload)
                self.char_selected = True
            elif svc_low == SVC_ACE_SDK_NTF:
                pass  # ACE 通知，无需处理
            elif svc_low == 0x09D4A768:  # ChitChatNtf
                pass

        # 检查 Response 类型
        if frame.message_type == MSG_RESPONSE:
            if frame.call_id > 0:
                pass  # 响应匹配

    def _parse_world_ntf(self, pb: bytes) -> None:
        """从 NotifyEnterWorld protobuf 中提取 World 连接信息"""
        pos = 0
        while pos < len(pb):
            tag, pos = decode_varint(pb, pos)
            if tag == 0:
                break
            fn = tag >> 3
            wt = tag & 7

            if wt == 0:  # varint
                v, pos = decode_varint(pb, pos)
                if fn == 5:
                    self.world_info.world_port = v
            elif wt == 2:  # length-delimited
                sz, pos = decode_varint(pb, pos)
                if sz is None:
                    break
                chunk = pb[pos:pos+sz]
                pos += sz

                if fn == 1:  # nested NotifyEnterWorld message
                    self._parse_world_ntf_inner(chunk)
                elif fn == 2:  # session_token (可能是外层)
                    try:
                        self.world_info.session_token = chunk.decode('utf-8', errors='replace')
                    except Exception:
                        pass
            else:
                break

        if self.world_info.is_valid() and self.on_world_info:
            self.on_world_info(self.world_info)

    def _parse_world_ntf_inner(self, chunk: bytes) -> None:
        """解析 NotifyEnterWorld 内层消息"""
        pos = 0
        while pos < len(chunk):
            tag, pos = decode_varint(chunk, pos)
            if tag == 0:
                break
            fn = tag >> 3
            wt = tag & 7

            if wt == 2:  # string
                sz, pos = decode_varint(chunk, pos)
                if sz is None:
                    break
                s = chunk[pos:pos+sz].decode('utf-8', errors='replace')
                pos += sz

                if fn == 1:
                    self.world_info.account_id = s
                elif fn == 2:
                    self.world_info.session_token = s
                elif fn == 3:
                    self.world_info.world_host = s
            elif wt == 0:  # varint
                v, pos = decode_varint(chunk, pos)
                if fn == 4:
                    self.world_info.world_port = v
            else:
                break

    # ── 高级流程 ──

    def login_flow(
        self,
        login_payload: bytes,
    ) -> bool:
        """执行完整登录流程"""
        if not self.connected and not self.connect():
            return False

        # Step 1: 发送 Login
        self.send_login(login_payload)
        time.sleep(0.3)

        # Step 2: 先等待服务器的初始响应 (zstd压缩帧)
        print("[GW] Waiting for initial server response...")
        time.sleep(0.5)
        frames = self.recv_frames(timeout=2.0)
        for f in frames:
            print(f"[GW] INIT: type=0x{f.message_type:04X} svc=0x{f.service_uuid:08X} "
                  f"payload={len(f.payload)}B compr={f.compressed} call_id={f.call_id} error={f.error_id}")
        
        # Step 3: 发送 keepalive + ACE
        self.send_keepalive()
        time.sleep(0.1)
        self.send_ace_report(2)
        time.sleep(0.1)

        # Step 4: 持续接收直到收到 World 信息
        print("[GW] Waiting for World info...")
        frames = self.recv_until_world_info(timeout=8.0)
        
        # DEBUG: 打印所有收到的帧
        if frames:
            for f in frames:
                print(f"[GW] RECV: type=0x{f.message_type:04X} svc=0x{f.service_uuid:08X} "
                      f"method=0x{f.method_id:04X} compr={f.compressed} "
                      f"payload={len(f.payload)}B call_id={f.call_id} error={f.error_id}")
                if f.payload and len(f.payload) < 500:
                    # 检查是否是 ASCII protobuf
                    try:
                        txt = f.payload.decode('ascii')
                        if any(32 <= ord(c) < 127 for c in txt[:50]):
                            print(f"       payload_text: {txt[:200]}")
                    except:
                        pass
        else:
            print("[GW] No frames received at all")

        if self.world_info.is_valid():
            self.logged_in = True
            print(f"[GW] [OK] World info received: {self.world_info.world_host}:{self.world_info.world_port}")
            print(f"[GW]      account={self.world_info.account_id}")
            print(f"[GW]      token={self.world_info.session_token[:20]}...")
        else:
            print("[GW] [WARN] No World info in response")
            # 尝试额外等待
            time.sleep(1.0)
            frames = self.recv_frames(timeout=2.0)
            for f in frames:
                self._process_frame(f)

        # Step 4: 发送 SelectChar
        self.send_ace_report(3)
        time.sleep(0.1)
        self.send_select_char()
        time.sleep(0.5)

        frames = self.recv_frames(timeout=2.0)
        for f in frames:
            self._process_frame(f)

        print(f"[GW] Login flow complete. Logged in: {self.logged_in}, Char selected: {self.char_selected}")
        return self.logged_in

    # ── 心跳维持 ──

    def start_keepalive_loop(self, interval: float = 3.0) -> threading.Thread:
        """启动后台心跳线程"""
        def _loop():
            while self.connected and self.sock:
                try:
                    time.sleep(interval)
                    self.send_keepalive()
                except Exception:
                    break

        t = threading.Thread(target=_loop, daemon=True)
        t.start()
        return t

    # ── 清理 ──

    def close(self) -> None:
        self.connected = False
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None
        print("[GW] Disconnected")


# ── 测试入口 ──

if __name__ == "__main__":
    from login_proto_v2 import build_login_outer, LoginSdkType, build_pay_ext_data

    gw = GatewaySession()

    required_env = (
        "STAR_OPEN_ID",
        "STAR_TOKEN",
        "STAR_AREA_ID_TOKEN",
        "STAR_PFKEY",
    )
    missing_env = [name for name in required_env if not os.environ.get(name)]
    if missing_env:
        raise SystemExit(
            f"Missing required environment variables: {', '.join(missing_env)}"
        )

    open_id = os.environ["STAR_OPEN_ID"]
    token = os.environ["STAR_TOKEN"]
    area_id_token = os.environ["STAR_AREA_ID_TOKEN"]
    pfkey = os.environ["STAR_PFKEY"]

    login_req = build_login_outer(
        open_id=open_id,
        token=token,
        area_id_token=area_id_token,
        sdk_type=LoginSdkType.WeGame,
        pay_ext_data=build_pay_ext_data(open_id, token, pfkey=pfkey),
    )

    print("[Test] Connecting to Gateway with credentials from the environment...")

    if not gw.connect():
        exit(1)

    success = gw.login_flow(login_req)
    print(f"\nResult: {'SUCCESS' if success else 'FAILED'}")
    print(f"World: {gw.world_info}")

    if success:
        gw.start_keepalive_loop()
        time.sleep(10)

    gw.close()
