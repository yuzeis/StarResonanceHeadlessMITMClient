"""
MITM Bridge — 连接 MITM Server 的 WebSocket 注入桥梁

通过 MITM Server 的 WebSocket API (port 18196) 发送注入命令，
复用 Star.exe 已认证的会话进行游戏操作。

用法:
    bridge = MitmBridge()
    bridge.connect()
    
    # 注入一个 Request
    result = bridge.inject(
        method_id=0x05,           # ReqServerTime
        service_uuid=103198054,   # WorldProxy
        payload_hex="08e4a8c2a206",  # protobuf 编码的请求
    )
    
    # 监听服务器响应
    for event in bridge.events():
        print(event)
"""

from __future__ import annotations

import json
import time
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Optional

import websocket


# MITM Server 默认地址
DEFAULT_WS_URL = "ws://127.0.0.1:18196/ws"

# 常用服务 UUID
WORLD_SERVICE_UUID = 103198054      # WorldProxy
WORLD_NTF_SERVICE_UUID = 1664308034 # WorldNtf


@dataclass
class InjectResult:
    """注入命令的结果"""
    success: bool
    call_id: int = 0
    method_id: int = 0
    wire_len: int = 0
    payload_len: int = 0
    error: str = ""
    raw_info: dict = field(default_factory=dict)


class MitmBridge:
    """MITM Server WebSocket 桥接客户端"""

    def __init__(self, url: str = DEFAULT_WS_URL):
        self.url = url
        self.ws: Optional[websocket.WebSocketApp] = None
        self._thread: Optional[threading.Thread] = None
        self._connected = False
        self._ready_for_inject = False
        self._session_status: dict = {}
        
        # 响应队列
        self._pending: dict[str, threading.Event] = {}
        self._results: dict[str, dict] = {}
        self._rid_counter = 0
        
        # 事件队列
        self._events: list[dict] = []
        self._events_lock = threading.Lock()
        self._on_event: Optional[Callable[[dict], None]] = None
        
        # 服务端推送的 packet 事件
        self._packets: list[dict] = []
        self._packets_lock = threading.Lock()

    # ── 连接管理 ──

    def connect(self, timeout: float = 5.0) -> bool:
        """连接到 MITM Server"""
        self._rid_counter = 0
        self._pending.clear()
        self._results.clear()
        
        self.ws = websocket.WebSocketApp(
            self.url,
            on_open=self._on_open,
            on_message=self._on_message,
            on_error=self._on_error,
            on_close=self._on_close,
        )
        
        self._thread = threading.Thread(target=self.ws.run_forever, daemon=True)
        self._thread.start()
        
        # 等待连接建立
        start = time.time()
        while not self._connected and time.time() - start < timeout:
            time.sleep(0.1)
        
        if not self._connected:
            return False
        
        # 等待 hello 消息确认会话状态
        time.sleep(0.5)
        return True

    def disconnect(self) -> None:
        """断开连接"""
        if self.ws:
            self.ws.close()
        self._connected = False

    @property
    def is_ready(self) -> bool:
        """是否有活跃的注入目标会话"""
        return self._connected and self._ready_for_inject

    # ── WebSocket 回调 ──

    def _on_open(self, ws) -> None:
        self._connected = True
        print("[Bridge] Connected to MITM Server")

    def _on_message(self, ws, message: str) -> None:
        try:
            data = json.loads(message)
        except json.JSONDecodeError:
            return
        
        msg_type = data.get("type", "")
        
        if msg_type == "hello":
            status = data.get("status", {})
            self._session_status = status
            self._ready_for_inject = status.get("ready_for_inject", False)
            print(f"[Bridge] Session: connected={status.get('connected')}, "
                  f"ready_for_inject={self._ready_for_inject}")
        
        elif msg_type == "inject_ack":
            rid = data.get("rid", "")
            if rid in self._pending:
                self._results[rid] = data.get("info", {})
                self._pending[rid].set()
        
        elif msg_type == "error":
            rid = data.get("rid", "")
            if rid in self._pending:
                self._results[rid] = {"error": data.get("error", "unknown error")}
                self._pending[rid].set()
        
        elif msg_type == "event":
            # 服务端推送的 packet 事件
            with self._packets_lock:
                self._packets.append(data)
            if self._on_event:
                try:
                    self._on_event(data)
                except Exception:
                    pass
        
        elif msg_type == "ack":
            rid = data.get("rid", "")
            if rid in self._pending:
                self._results[rid] = data
                self._pending[rid].set()

    def _on_error(self, ws, error) -> None:
        print(f"[Bridge] Error: {error}")

    def _on_close(self, ws, close_status_code, close_msg) -> None:
        self._connected = False
        self._ready_for_inject = False
        print(f"[Bridge] Disconnected")

    # ── 命令发送 ──

    def _next_rid(self) -> str:
        self._rid_counter += 1
        return f"inj_{self._rid_counter}"

    def _send_cmd(self, cmd: dict) -> dict:
        """发送命令并等待响应"""
        if not self.ws or not self._connected:
            return {"error": "not connected"}
        
        rid = self._next_rid()
        cmd["type"] = "cmd"
        cmd["rid"] = rid
        
        event = threading.Event()
        self._pending[rid] = event
        
        try:
            self.ws.send(json.dumps(cmd))
        except Exception as e:
            self._pending.pop(rid, None)
            return {"error": str(e)}
        
        # 等待响应 (最多 5 秒)
        if event.wait(timeout=5.0):
            result = self._results.pop(rid, {"error": "no response"})
            self._pending.pop(rid, None)
            return result
        else:
            self._pending.pop(rid, None)
            return {"error": "timeout"}

    def inject(
        self,
        method_id: int,
        payload_hex: str = "",
        service_uuid: int = WORLD_SERVICE_UUID,
        packet_kind: str = "Request",
        stub_id: int = 0,
        call_id: Optional[int] = None,
    ) -> InjectResult:
        """
        向游戏服务器注入一个 RPC 帧。
        
        Args:
            method_id: RPC 方法 ID (如 0x05 = ReqServerTime)
            payload_hex: protobuf 编码的请求体 (hex 字符串)
            service_uuid: 服务 UUID (默认 WorldProxy)
            packet_kind: "Request" 或 "Notify"
            stub_id: stub ID (通常为 0)
            call_id: 显式 call_id (None = 自动分配)
        
        Returns:
            InjectResult
        """
        cmd: dict[str, Any] = {
            "op": "inject",
            "opcode_hex": f"0x{method_id:X}",
            "service_uuid": service_uuid,
            "payload_hex": payload_hex,
            "packet_kind": packet_kind,
            "stub_id": stub_id,
            "direction": "c2s",
        }
        if call_id is not None:
            cmd["call_id"] = call_id

        result = self._send_cmd(cmd)
        
        if "error" in result:
            return InjectResult(success=False, method_id=method_id, error=result["error"])
        
        return InjectResult(
            success=True,
            call_id=result.get("call_id", 0),
            method_id=result.get("method_id", method_id),
            wire_len=result.get("wire_len", 0),
            payload_len=result.get("payload_len", 0),
            raw_info=result,
        )

    def inject_request(
        self,
        method_id: int,
        payload_hex: str = "",
        service_uuid: int = WORLD_SERVICE_UUID,
    ) -> InjectResult:
        """注入 Request (RPC 调用)"""
        return self.inject(method_id, payload_hex, service_uuid, "Request")

    def inject_notify(
        self,
        method_id: int,
        payload_hex: str = "",
        service_uuid: int = WORLD_SERVICE_UUID,
    ) -> InjectResult:
        """注入 Notify (通知)"""
        return self.inject(method_id, payload_hex, service_uuid, "Notify")

    # ── 事件监听 ──

    def on_packet(self, callback: Callable[[dict], None]) -> None:
        """设置 packet 事件回调"""
        self._on_event = callback

    def get_packets(self, clear: bool = True) -> list[dict]:
        """获取缓存的 packet 事件"""
        with self._packets_lock:
            packets = list(self._packets)
            if clear:
                self._packets.clear()
        return packets

    def wait_for_inject_ready(self, timeout: float = 15.0) -> bool:
        """等待 Star.exe 连接并完成认证"""
        start = time.time()
        while time.time() - start < timeout:
            if self._ready_for_inject:
                return True
            time.sleep(0.5)
        return False

    # ── 状态查询 ──

    def get_status(self) -> dict:
        """获取会话状态"""
        return dict(self._session_status)

    def get_active_methods(self) -> list[dict]:
        """获取可用的 RPC 方法列表 (从 MITM Server 的 opcodes API)"""
        import urllib.request
        try:
            url = self.url.replace("/ws", "/api/opcodes").replace("ws://", "http://")
            with urllib.request.urlopen(url, timeout=5) as resp:
                return json.loads(resp.read())
        except Exception:
            return []


# ── 便捷函数 ──

def connect_and_wait(url: str = DEFAULT_WS_URL, timeout: float = 20.0) -> Optional[MitmBridge]:
    """连接 MITM Server 并等待注入就绪"""
    bridge = MitmBridge(url)
    if not bridge.connect(timeout=5.0):
        print("[Bridge] Connection failed")
        return None
    
    print("[Bridge] Waiting for Star.exe session...")
    if not bridge.wait_for_inject_ready(timeout=timeout):
        print("[Bridge] Timeout waiting for injection readiness")
        print("[Bridge] Make sure: 1) Star.exe is running  2) MITM Server WinDivert is active")
        bridge.disconnect()
        return None
    
    print("[Bridge] Ready for injection!")
    return bridge
