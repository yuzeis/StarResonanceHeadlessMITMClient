"""
本地 Mock 服务器 — 模拟 Gateway + World 服务器行为

支持：
- Gateway mock (port 19090): 响应 Login、SelectChar 等 gateway 请求
- World mock (port 19091): 响应 ReqServerTime、NewMove 等 world 请求
- 可配置的响应延迟和预设回复
"""

from __future__ import annotations

import socket
import struct
import sys
import threading
import time
from pathlib import Path

# 确保可以导入 frame_codec
sys.path.insert(0, str(Path(__file__).resolve().parent))
from frame_codec import (
    ServiceFrame, WorldFrame, GatewayFrame, OuterFrame,
    SVC_WORLD_PROXY, SVC_WORLD_NTF, SVC_GRPC_CHARACTOR,
    SVC_WORLD_LOGIN_NTF, SVC_ACE_SDK_NTF,
    FRAME_TYPE_WORLD_C2S, FRAME_TYPE_WORLD_S2C,
    FRAME_TYPE_GATEWAY_CTRL,
    PROXY_SERVICES,
    encode_varint_field, encode_length_delimited,
    build_world_request,
    build_world_response,
)


# ── Mock 响应预设 ──

def _now_ms() -> int:
    return int(time.time() * 1000)


# Gateway 响应：收到 Login -> 回 Login 的响应
MOCK_GATEWAY_RESPONSES: dict[tuple[int, int], list[tuple[int, bytes]]] = {
    # GrpcCharactorProxy
    (SVC_GRPC_CHARACTOR, 0x01): [  # Login -> 发送 AceSdkNtf.NotifyLoginAntiData
        (SVC_ACE_SDK_NTF, encode_varint_field(1, 1)),
    ],
    (SVC_GRPC_CHARACTOR, 0x03): [  # SelectChar -> 发送 WorldLoginNtf.NotifyEnterWorld
        (SVC_WORLD_LOGIN_NTF, encode_varint_field(1, 1)),
    ],
}

# World 响应
MOCK_WORLD_RESPONSES: dict[int, list[tuple[int, bytes]]] = {
    0x05: [  # ReqServerTime -> SyncServerTime
        (0x2B, (
            encode_varint_field(1, _now_ms()) +
            encode_varint_field(2, _now_ms())
        )),
    ],
    0x3D: [  # NewMove -> SyncNearDeltaInfo (简单 ACK)
        (0x2D, encode_varint_field(1, 1)),
    ],
}


class MockServer:
    """通用 mock 服务器基类"""

    def __init__(self, host: str, port: int, label: str):
        self.host = host
        self.port = port
        self.label = label
        self._running = False
        self._server: socket.socket | None = None

    def start(self):
        self._running = True
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind((self.host, self.port))
        self._server.listen(5)
        self._server.settimeout(1.0)
        print(f"[{self.label}] listening on {self.host}:{self.port}")

        while self._running:
            try:
                conn, addr = self._server.accept()
                print(f"[{self.label}] client connected: {addr[0]}:{addr[1]}")
                t = threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True)
                t.start()
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self):
        self._running = False
        if self._server:
            self._server.close()

    def _handle_client(self, conn: socket.SocketType, addr):
        raise NotImplementedError


class GatewayMockServer(MockServer):
    """Gateway mock (type 1 帧)"""

    def __init__(self, host: str = "127.0.0.1", port: int = 19090):
        super().__init__(host, port, "GatewayMock")

    def _handle_client(self, conn: socket.SocketType, addr):
        buf = bytearray()
        try:
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)

                # 解析完整帧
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
                        try:
                            gf = GatewayFrame.decode_body(of.body)
                            for sf in gf.service_frames:
                                responses = MOCK_GATEWAY_RESPONSES.get(
                                    (sf.service_id, sf.effective_method_id), []
                                )
                                eff_mid = sf.effective_method_id
                                print(
                                    f"[GatewayMock] <- {sf.describe()} "
                                    f"-> {len(responses)} response(s)"
                                )
                                for resp_svc, resp_pb in responses:
                                    # 构建响应帧 (type 1)
                                    resp_sf = ServiceFrame(
                                        service_id=resp_svc,
                                        method_id=1,  # 通知类通常 method=1
                                        protobuf_body=resp_pb,
                                    )
                                    resp_gf = GatewayFrame(service_frames=[resp_sf])
                                    resp_wire = resp_gf.encode()
                                    conn.sendall(resp_wire)
                                    time.sleep(0.05)
                        except ValueError as e:
                            print(f"[GatewayMock] decode error: {e}")
                    else:
                        print(f"[GatewayMock] unexpected frame type: {of.frame_type}")
        except (ConnectionResetError, BrokenPipeError):
            pass
        finally:
            conn.close()
            print(f"[GatewayMock] client disconnected: {addr[0]}:{addr[1]}")


class WorldMockServer(MockServer):
    """World mock (type 5/6 帧)"""

    def __init__(self, host: str = "127.0.0.1", port: int = 19091):
        super().__init__(host, port, "WorldMock")
        self._seq = 0

    def _handle_client(self, conn: socket.SocketType, addr):
        buf = bytearray()
        try:
            while True:
                chunk = conn.recv(4096)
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

                    if of.frame_type == FRAME_TYPE_WORLD_C2S:
                        try:
                            wf = WorldFrame.decode_body(of.body)
                            for sf in wf.service_frames:
                                responses = MOCK_WORLD_RESPONSES.get(
                                    sf.effective_method_id, []
                                )
                                print(
                                    f"[WorldMock] <- {sf.describe()} "
                                    f"(seq={wf.outer_seq}) "
                                    f"-> {len(responses)} response(s)"
                                )
                                for resp_method, resp_pb in responses:
                                    self._seq += 1
                                    resp_wire = build_world_response(
                                        service_id=SVC_WORLD_NTF,
                                        method_id=resp_method,
                                        protobuf_body=resp_pb,
                                        outer_seq=self._seq,
                                    )
                                    conn.sendall(resp_wire)
                                    time.sleep(0.05)
                        except ValueError as e:
                            print(f"[WorldMock] decode error: {e}")
                    elif of.frame_type == 4:
                        # keepalive, ignore
                        pass
                    else:
                        print(f"[WorldMock] frame type={of.frame_type}, len={of.total_length}")
        except (ConnectionResetError, BrokenPipeError):
            pass
        finally:
            conn.close()
            print(f"[WorldMock] client disconnected: {addr[0]}:{addr[1]}")


def start_mock_servers():
    """启动 gateway + world mock 服务器"""
    gw = GatewayMockServer("127.0.0.1", 19090)
    world = WorldMockServer("127.0.0.1", 19091)

    gw_thread = threading.Thread(target=gw.start, daemon=True)
    world_thread = threading.Thread(target=world.start, daemon=True)

    gw_thread.start()
    world_thread.start()

    print("Mock servers started:")
    print("  Gateway: 127.0.0.1:19090 (type 1 frames)")
    print("  World:   127.0.0.1:19091 (type 5/6 frames)")
    print("Press Ctrl+C to stop")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down...")
        gw.stop()
        world.stop()


if __name__ == "__main__":
    start_mock_servers()
