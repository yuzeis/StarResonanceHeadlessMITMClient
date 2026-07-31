"""
Token Capture — 从 MITM Server 截获的流量中提取登录凭据

路径 B: 监听 MITM Server WebSocket 事件流，
当 Star.exe 通过 MITM Server 登录时自动捕获:
- Login token
- openId
- World 连接信息 (host, port, sessionToken)

用法:
    # 1. 启动 MITM Server (run.bat)
    # 2. 运行 token capture:
    python token_capture.py
    # 3. 启动 Star.exe 并登录
    # 4. Token 将自动保存到 AccountKeyTest.txt

捕获完成后可独立使用 token 进行 Headless 登录 (gateway_session_v2.py)
"""

from __future__ import annotations

import json
import os
import re
import time
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import websocket


DEFAULT_WS_URL = "ws://127.0.0.1:18196/ws"
OUTPUT_PATH = Path(__file__).resolve().parent / "AccountKeyTest.txt"

# 服务 UUID
SVC_GRPC_CHARACTOR = 0x4979F6D5
SVC_WORLD_LOGIN_NTF = 0x04A84519

# Login 方法 ID
METHOD_LOGIN = 0x01

# Token 正则 (用于从 payload hex/protobuf 中提取)
TOKEN_PATTERN = re.compile(rb'[A-Fa-f0-9]{32,}')
UUID_PATTERN = re.compile(rb'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}')


@dataclass
class CapturedCredentials:
    """捕获的登录凭据"""
    open_id: str = ""
    token: str = ""
    sdk_type: int = 0
    channel_id: int = 0
    platform_type: int = 0
    client_version: str = ""
    client_resource_version: str = ""
    
    # World 信息
    account_id: str = ""
    session_token: str = ""
    world_host: str = ""
    world_port: int = 0
    
    # 元数据
    captured_at: float = 0.0
    source: str = ""
    
    def is_complete(self) -> bool:
        """是否收集到足够的凭据"""
        return bool(self.token and self.session_token and self.world_port > 0)
    
    def has_login(self) -> bool:
        return bool(self.token and self.open_id)
    
    def has_world_info(self) -> bool:
        return bool(self.session_token and self.world_port > 0)


def decode_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
    """解码 protobuf varint"""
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


def extract_strings_from_protobuf(pb: bytes) -> list[bytes]:
    """从 protobuf 二进制中提取所有 string 字段值"""
    strings = []
    pos = 0
    while pos < len(pb):
        tag, pos = decode_varint(pb, pos)
        if tag == 0:
            break
        wt = tag & 7
        if wt == 2:  # length-delimited
            sz, pos = decode_varint(pb, pos)
            if sz > 0 and pos + sz <= len(pb):
                chunk = pb[pos:pos+sz]
                pos += sz
                # 检查是否是可打印字符串
                try:
                    if all(32 <= b < 127 or b in (10, 13) for b in chunk):
                        strings.append(chunk)
                    else:
                        # 可能是嵌套 message，递归解析
                        nested = extract_strings_from_protobuf(chunk)
                        strings.extend(nested)
                except Exception:
                    pass
        elif wt == 0:  # varint
            _, pos = decode_varint(pb, pos)
        elif wt == 5:  # fixed32
            pos += 4
        else:
            break
    return strings


def extract_token_from_payload(payload_hex: str) -> dict:
    """从 payload hex 中提取 token 和 openId"""
    try:
        payload = bytes.fromhex(payload_hex)
    except ValueError:
        return {}
    
    result = {}
    strings = extract_strings_from_protobuf(payload)
    
    for s in strings:
        try:
            text = s.decode('ascii')
        except UnicodeDecodeError:
            # 尝试 UTF-8
            try:
                text = s.decode('utf-8')
            except UnicodeDecodeError:
                continue
        
        # Token: 通常是 32 个十六进制字符
        if re.match(r'^[A-Fa-f0-9]{32}$', text) and len(text) == 32:
            result["token"] = text
        
        # openId: 通常是纯数字
        elif re.match(r'^\d{15,25}$', text):
            result["open_id"] = text
        
        # sessionToken: UUID 格式
        elif re.match(r'^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$', text):
            result["session_token"] = text
        
        # accountId
        elif re.match(r'^1_\d{15,25}$', text):
            result["account_id"] = text
        
        # 版本号
        elif re.match(r'^\d+\.\d+\.\d+\.\d+$', text):
            if "." in text:
                if "client_version" not in result:
                    result["client_version"] = text
                elif "resource_version" not in result:
                    result["client_resource_version"] = text
        
        # 世界主机名
        elif "panda" in text.lower() or "tencent" in text.lower():
            result["world_host"] = text
    
    return result


def format_credentials_file(creds: CapturedCredentials) -> str:
    """格式化凭据文件内容"""
    lines = [
        "# Star Resonance Headless Client — Credentials File",
        f"# Captured via MITM Server token_capture.py",
        f"# Captured at: {time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(creds.captured_at))}" if creds.captured_at else "",
        f"# Source: {creds.source}",
        "",
        "[Gateway]",
        "host = 153.37.103.47",
        "port = 5003",
        "",
        "[LoginRequest]",
        f"openId = {creds.open_id}",
        f"token = {creds.token}",
        f"channelId = {creds.channel_id}",
        f"sdkType = {creds.sdk_type}",
        f"platformType = {creds.platform_type}",
        f"clientVersion = {creds.client_version or '1.2.41038.0'}",
        f"clientResourceVersion = {creds.client_resource_version or '0.0.41038.0'}",
        "",
        "[NotifyEnterWorld]",
        f"accountId = {creds.account_id}",
        f"sessionToken = {creds.session_token}",
        f"worldHost = {creds.world_host}",
        f"worldPort = {creds.world_port}",
        "",
        "[Notes]",
        f"- Token captured at {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(creds.captured_at)) if creds.captured_at else 'unknown'}",
        "- Token is per-session and will expire",
        "- Use gateway_session_v2.py to test the token",
        "- Re-capture a fresh token if login fails",
    ]
    return "\n".join(lines)


class TokenCapture:
    """从 MITM Server WebSocket 捕获登录凭据"""

    def __init__(self, ws_url: str = DEFAULT_WS_URL):
        self.ws_url = ws_url
        self.ws: Optional[websocket.WebSocketApp] = None
        self._thread: Optional[threading.Thread] = None
        self._connected = False
        self._stop_event = threading.Event()
        
        # 捕获的凭据
        self.credentials = CapturedCredentials()
        self._login_captured = False
        self._world_captured = False

    def connect(self, timeout: float = 10.0) -> bool:
        """连接到 MITM Server"""
        self.ws = websocket.WebSocketApp(
            self.ws_url,
            on_open=self._on_open,
            on_message=self._on_message,
            on_error=self._on_error,
            on_close=self._on_close,
        )
        
        self._thread = threading.Thread(target=self.ws.run_forever, daemon=True)
        self._thread.start()
        
        start = time.time()
        while not self._connected and time.time() - start < timeout:
            time.sleep(0.1)
        
        return self._connected

    def disconnect(self) -> None:
        self._stop_event.set()
        if self.ws:
            self.ws.close()
        self._connected = False

    def _on_open(self, ws) -> None:
        self._connected = True
        print("[Capture] Connected to MITM Server WebSocket")

    def _on_message(self, ws, message: str) -> None:
        try:
            data = json.loads(message)
        except json.JSONDecodeError:
            return
        
        msg_type = data.get("type", "")
        
        if msg_type == "event":
            self._process_packet_event(data)
        elif msg_type == "hello":
            status = data.get("status", {})
            print(f"[Capture] Session status: connected={status.get('connected')}")

    def _on_error(self, ws, error) -> None:
        pass  # 静默

    def _on_close(self, ws, code, msg) -> None:
        self._connected = False
        print("[Capture] WebSocket closed")

    def _process_packet_event(self, data: dict) -> None:
        """处理 packet 事件，提取凭据"""
        decoded = data.get("decoded", {})
        star = decoded.get("star", {})
        route = decoded.get("route", {})
        
        service_uuid = star.get("service_uuid", 0)
        method_id = star.get("method_id", 0)
        kind = star.get("kind", "")
        direction = data.get("direction", "")
        
        # 1. 捕获 Login Request (c2s, GrpcCharactorProxy, method=0x01)
        if (direction == "c2s" and 
            service_uuid == SVC_GRPC_CHARACTOR and 
            method_id == METHOD_LOGIN):
            
            payload_hex = data.get("payload_preview_hex", "")
            if payload_hex:
                extracted = extract_token_from_payload(payload_hex)
                if extracted.get("token"):
                    self.credentials.token = extracted["token"]
                    self.credentials.open_id = extracted.get("open_id", "")
                    self.credentials.client_version = extracted.get("client_version", "")
                    self.credentials.client_resource_version = extracted.get("client_resource_version", "")
                    self.credentials.captured_at = time.time()
                    self.credentials.source = "MITM_WebSocket_Login"
                    self._login_captured = True
                    print(f"\n[Capture] *** LOGIN TOKEN CAPTURED ***")
                    print(f"  openId: {self.credentials.open_id}")
                    print(f"  token:  {self.credentials.token[:16]}...")
                    self._try_save()
        
        # 2. 捕获 NotifyEnterWorld (s2c, service=0x04A84519)
        if (direction == "s2c" and 
            service_uuid == SVC_WORLD_LOGIN_NTF):
            
            payload_hex = data.get("payload_preview_hex", "")
            route_info = decoded.get("route", {})
            
            if payload_hex:
                extracted = extract_token_from_payload(payload_hex)
                if extracted.get("session_token"):
                    self.credentials.session_token = extracted["session_token"]
                    self.credentials.account_id = extracted.get("account_id", "")
                    self.credentials.world_host = extracted.get("world_host", "")
                    self._world_captured = True
                    print(f"\n[Capture] *** WORLD INFO CAPTURED ***")
                    print(f"  accountId:    {self.credentials.account_id}")
                    print(f"  sessionToken: {self.credentials.session_token[:20]}...")
                    print(f"  worldHost:    {self.credentials.world_host}")
                    self._try_save()
            
            # 从 route 信息提取 worldPort (如果有)
            # 通常 worldPort 在 protobuf 的 varint 字段中
            if payload_hex:
                try:
                    pb = bytes.fromhex(payload_hex)
                    pos = 0
                    while pos < len(pb):
                        tag, pos = decode_varint(pb, pos)
                        if tag == 0:
                            break
                        fn = tag >> 3
                        wt = tag & 7
                        if wt == 0:  # varint
                            v, pos = decode_varint(pb, pos)
                            if fn == 5:  # 可能是 worldPort
                                if 10000 <= v <= 65535:
                                    self.credentials.world_port = v
                                    print(f"  worldPort:    {v}")
                        elif wt == 2:
                            sz, pos = decode_varint(pb, pos)
                            if sz > 0 and pos + sz <= len(pb):
                                pos += sz
                        else:
                            break
                except Exception:
                    pass

    def _try_save(self) -> None:
        """如果收集到足够信息，保存凭据文件"""
        if self.credentials.has_login() and self.credentials.has_world_info():
            # 有 worldPort 则保存
            if self.credentials.world_port > 0:
                self._save_credentials()
            # 或者只有 World host，使用默认端口范围
            elif self.credentials.world_host:
                self._save_credentials()
    
    def _save_credentials(self) -> None:
        """保存凭据到文件"""
        content = format_credentials_file(self.credentials)
        try:
            OUTPUT_PATH.write_text(content, encoding="utf-8")
            print(f"\n[Capture] Credentials saved to: {OUTPUT_PATH}")
            print(f"[Capture] You can now run: python gateway_session_v2.py")
        except OSError as e:
            print(f"[Capture] Failed to save credentials: {e}")

    def wait_for_capture(self, timeout: float = 120.0) -> bool:
        """等待凭据捕获完成"""
        print("[Capture] Waiting for Star.exe login through MITM Server...")
        print("[Capture] (Start Star.exe now if you haven't)")
        start = time.time()
        while time.time() - start < timeout:
            if self.credentials.is_complete():
                return True
            if self._stop_event.is_set():
                return False
            time.sleep(0.5)
        return False


def main():
    print("=" * 55)
    print("  Star Resonance Token Capture")
    print("  Captures fresh login credentials from MITM traffic")
    print("=" * 55)
    print()
    
    capture = TokenCapture()
    
    if not capture.connect():
        print("[!] Failed to connect to MITM Server WebSocket")
        print("    Make sure MITM Server is running (run.bat)")
        return 1
    
    print("[Capture] Connected. Waiting for Star.exe to login...")
    print()
    
    try:
        if capture.wait_for_capture(timeout=120.0):
            print("\n[Capture] Done! Token saved successfully.")
            return 0
        else:
            if capture.credentials.has_login():
                print("\n[Capture] Partial capture: got login token but no World info.")
                print("[Capture] Credentials saved with available data.")
                capture._save_credentials()
                return 0
            else:
                print("\n[!] Timeout: No login detected.")
                print("    Did Star.exe complete the login flow?")
                return 1
    except KeyboardInterrupt:
        print("\n[Capture] Interrupted.")
        return 0
    finally:
        capture.disconnect()


if __name__ == "__main__":
    exit(main())
