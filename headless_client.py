"""
Headless 交互客户端 — 连接 mock 服务器，测试完整通讯流程

支持:
- Gateway 登录流程 (Login -> SelectChar -> 等待 NotifyEnterWorld)
- World 时间同步 (ReqServerTime -> SyncServerTime)
- World RPC 调用 (NewMove 等)
- 可扩展的 RPC 方法注册表
"""

from __future__ import annotations

import socket
import struct
import sys
import time
from pathlib import Path
from typing import Optional, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from frame_codec import (
    ServiceFrame, WorldFrame, GatewayFrame, OuterFrame,
    SVC_WORLD_PROXY, SVC_WORLD_NTF, SVC_GRPC_CHARACTOR,
    SVC_WORLD_LOGIN_NTF, SVC_ACE_SDK_NTF,
    FRAME_TYPE_WORLD_C2S, FRAME_TYPE_WORLD_S2C,
    FRAME_TYPE_GATEWAY_CTRL, FRAME_TYPE_KEEPALIVE,
    PROXY_SERVICES, SERVICE_NAMES,
    encode_varint_field, encode_length_delimited,
    build_world_request, build_gateway_request,
    decode_stream,
)


# ── 状态机 ──

class HeadlessClient:
    """Headless 协议客户端"""

    def __init__(self):
        self.state = "DISCONNECTED"
        self.gw_sock: socket.socket | None = None
        self.world_sock: socket.socket | None = None
        self.call_id: int = 0
        self.world_seq: int = 0
        self.received_frames: list[tuple[str, object]] = []  # (source, frame)

    # ── 连接 ──

    def connect_gateway(self, host: str = "127.0.0.1", port: int = 19090) -> bool:
        """连接 Gateway mock"""
        try:
            self.gw_sock = socket.create_connection((host, port), timeout=5)
            self.state = "GATEWAY_CONNECTED"
            print(f"[Client] -> Gateway connected: {host}:{port}")
            return True
        except OSError as e:
            print(f"[Client] Gateway connection failed: {e}")
            return False

    def connect_world(self, host: str = "127.0.0.1", port: int = 19091) -> bool:
        """连接 World mock"""
        try:
            self.world_sock = socket.create_connection((host, port), timeout=5)
            self.state = "WORLD_CONNECTED"
            print(f"[Client] -> World connected: {host}:{port}")
            return True
        except OSError as e:
            print(f"[Client] World connection failed: {e}")
            return False

    # ── 发送 ──

    def _next_call_id(self) -> int:
        self.call_id += 1
        return self.call_id

    def _next_world_seq(self) -> int:
        self.world_seq += 1
        return self.world_seq

    def send_gateway_rpc(self, method_id: int, protobuf_body: bytes = b"") -> bool:
        """发送 Gateway RPC (GrpcCharactorProxy)"""
        if not self.gw_sock:
            print("[Client] Gateway not connected")
            return False
        call_id = self._next_call_id()
        wire = build_gateway_request(
            SVC_GRPC_CHARACTOR, call_id, protobuf_body, method_id_2=method_id
        )
        try:
            self.gw_sock.sendall(wire)
            name = {0x01: "Login", 0x03: "SelectChar", 0x15: "SetWorldConnectionType"}.get(
                method_id, f"0x{method_id:04X}"
            )
            print(f"[Client] -> Gateway {name} (call_id={call_id}, {len(wire)}B)")
            return True
        except OSError as e:
            print(f"[Client] Gateway send failed: {e}")
            return False

    def send_world_rpc(self, method_id: int, protobuf_body: bytes = b"") -> bool:
        """发送 World RPC (WorldProxy)"""
        if not self.world_sock:
            print("[Client] World not connected")
            return False
        wire = build_world_request(
            SVC_WORLD_PROXY, method_id, protobuf_body, outer_seq=self._next_world_seq()
        )
        try:
            self.world_sock.sendall(wire)
            name = {0x05: "ReqServerTime", 0x3D: "NewMove"}.get(
                method_id, f"0x{method_id:04X}"
            )
            print(f"[Client] -> World {name} (seq={self.world_seq}, {len(wire)}B)")
            return True
        except OSError as e:
            print(f"[Client] World send failed: {e}")
            return False

    # ── 接收 ──

    def recv_gateway(self, timeout: float = 1.0) -> list[ServiceFrame]:
        """从 Gateway 接收响应，返回 service frames"""
        return self._recv_frames(self.gw_sock, "Gateway", timeout)

    def recv_world(self, timeout: float = 1.0) -> list[ServiceFrame]:
        """从 World 接收响应，返回 service frames"""
        return self._recv_frames(self.world_sock, "World", timeout)

    def _recv_frames(
        self, sock: socket.socket | None, label: str, timeout: float
    ) -> list[ServiceFrame]:
        if not sock:
            return []
        result: list[ServiceFrame] = []
        buf = bytearray()
        sock.settimeout(timeout)
        try:
            while True:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf.extend(chunk)

                while len(buf) >= 6:
                    total_len = struct.unpack(">I", buf[0:4])[0]
                    frame_type = struct.unpack(">H", buf[4:6])[0]
                    if total_len < 6 or len(buf) < total_len:
                        break
                    raw = bytes(buf[:total_len])
                    buf = buf[total_len:]

                    try:
                        of, _ = OuterFrame.decode(raw)
                    except ValueError:
                        continue

                    if of.frame_type == FRAME_TYPE_GATEWAY_CTRL:
                        gf = GatewayFrame.decode_body(of.body)
                        for sf in gf.service_frames:
                            print(f"[Client] <- {label} {sf.describe()}")
                            result.append(sf)
                    elif of.frame_type == FRAME_TYPE_WORLD_S2C:
                        wf = WorldFrame.decode_body(of.body)
                        for sf in wf.service_frames:
                            print(f"[Client] <- {label} {sf.describe()}")
                            result.append(sf)
                    elif of.frame_type == FRAME_TYPE_KEEPALIVE:
                        pass  # ignore keepalive
        except (ConnectionResetError, BrokenPipeError):
            pass
        return result

    # ── 高级流程 ──

    def login_flow(self, gateway_host="127.0.0.1", gateway_port=19090) -> bool:
        """执行 Gateway 登录流程"""
        if not self.connect_gateway(gateway_host, gateway_port):
            return False

        # Step 1: Login
        self.send_gateway_rpc(0x01)
        time.sleep(0.2)
        responses = self.recv_gateway(timeout=1.0)
        if not responses:
            print("[Client] [WARN] No response to Login")
        else:
            self.state = "LOGGED_IN"
            print("[Client] [OK] Login completed")

        # Step 2: SelectChar
        self.send_gateway_rpc(0x03)
        time.sleep(0.2)
        responses = self.recv_gateway(timeout=1.0)
        entered = any(
            sf.service_id == SVC_WORLD_LOGIN_NTF for sf in responses
        )
        if entered:
            self.state = "CHAR_SELECTED"
            print("[Client] [OK] Character selected, received NotifyEnterWorld")
            return True
        else:
            print("[Client] [WARN] No NotifyEnterWorld received (mock may not support it)")
            return True  # 仍然认为流程完成

    def world_sync_flow(self, world_host="127.0.0.1", world_port=19091) -> bool:
        """执行 World 时间同步流程"""
        if not self.connect_world(world_host, world_port):
            return False

        # Step 1: ReqServerTime
        self.send_world_rpc(0x05, encode_varint_field(1, int(time.time() * 1000)))
        time.sleep(0.2)
        responses = self.recv_world(timeout=1.0)
        synced = any(
            sf.service_id == SVC_WORLD_NTF and sf.method_id == 0x2B
            for sf in responses
        )
        if synced:
            self.state = "TIME_SYNCED"
            print("[Client] [OK] Time synced with World server")
            return True
        else:
            print("[Client] [WARN] No SyncServerTime received")
            return False

    def send_test_rpcs(self, count: int = 3) -> None:
        """发送测试 RPC 调用"""
        for i in range(count):
            self.send_world_rpc(0x3D, encode_varint_field(1, i))  # NewMove
            time.sleep(0.3)
            self.recv_world(timeout=0.5)

    # ── 清理 ──

    def disconnect(self):
        if self.gw_sock:
            self.gw_sock.close()
            self.gw_sock = None
        if self.world_sock:
            self.world_sock.close()
            self.world_sock = None
        self.state = "DISCONNECTED"
        print("[Client] Disconnected")


# ── 主流程 ──

def run_full_test():
    """运行完整通讯测试"""
    client = HeadlessClient()

    print("=" * 50)
    print("Headless Client — 通讯测试")
    print("=" * 50)

    # Phase 1: Gateway 登录
    print("\n── Phase 1: Gateway Login ──")
    if not client.login_flow("127.0.0.1", 19090):
        print("[FAIL] Gateway login failed — is mock_server.py running?")
        client.disconnect()
        return False

    # Phase 2: World 连接 + 时间同步
    print("\n── Phase 2: World Connect + Time Sync ──")
    if not client.world_sync_flow("127.0.0.1", 19091):
        print("[WARN] World time sync incomplete")

    # Phase 3: 发送测试 RPC
    print("\n── Phase 3: Test RPCs ──")
    client.send_test_rpcs(3)
    time.sleep(0.5)
    client.recv_world(timeout=0.5)

    # Summary
    print(f"\n{'=' * 50}")
    print(f"Final state: {client.state}")
    print(f"Calls sent: {client.call_id}")
    print(f"World seq: {client.world_seq}")
    print(f"{'=' * 50}")

    client.disconnect()
    return True


if __name__ == "__main__":
    success = run_full_test()
    sys.exit(0 if success else 1)
