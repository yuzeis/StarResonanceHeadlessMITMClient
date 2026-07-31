"""
Headless Client V2 — 通过 MITM Bridge 操作游戏

依赖 MITM Server (StarResonanceMITMServer_Ver1.2_Tiefpunkt) 运行中，
且 Star.exe 已通过 MITM Server 完成认证。

用法:
    # 1. 启动 MITM Server (run.bat)
    # 2. 启动 Star.exe 并登录
    # 3. 运行 Headless Client:
    python headless_client_v2.py
    
    # 或作为库使用:
    from headless_client_v2 import HeadlessClient
    client = HeadlessClient()
    client.connect_and_wait()
    client.req_server_time()
    client.move_to(100.0, 200.0, 0.0)
"""

from __future__ import annotations

import json
import struct
import time
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from mitm_bridge import MitmBridge, InjectResult, connect_and_wait, WORLD_SERVICE_UUID


# ── 常用 RPC 方法 ID ──

class Methods:
    """WorldProxy 方法 ID 常量"""
    # 基础
    ReqServerTime       = 0x0005
    ReqInsight          = 0x000D
    ConnectWorld        = 0x1002
    
    # 移动
    NewMove             = 0x20005
    
    # 场景
    RegIntoScene        = 0x6001
    ReqSwitchScene      = 0x6002
    LoadMapSuccess      = 0x6003
    LeaveScene          = 0x6004
    
    # 交互
    Interaction         = 0x2F001
    InteractionWithNPC  = 0x1D006
    ApplicationInteraction = 0x1D001
    DialogCallBack      = 0x0014
    
    # 战斗
    UseSkill            = 0x3001
    UserResurrection    = 0x3005
    
    # 物品
    UseItem             = 0x4001
    SortPackage         = 0x4002
    DecomposeItem       = 0x4003
    LockItem            = 0x400F
    
    # 动作/表情
    PlayEmote           = 0x0008
    PlayAction          = 0x0015
    
    # 任务
    AcceptQuest         = 0x8004
    GiveupQuest         = 0x8008
    GetWorldQuestAward  = 0x8003
    
    # 商店
    BuyShopItem         = 0x29001
    RefreshShop         = 0x29004
    GetShopItemList     = 0x29065
    
    # 交易所
    ExchangeBuyItem     = 0x41001
    ExchangePutItem     = 0x41003
    ExchangeTakeItem    = 0x41004
    GetExchangeItem     = 0x41066
    ExchangeSellItem    = 0x41067
    ExchangeList        = 0x41065
    ExchangeSaleData    = 0x41072
    ExchangeCare        = 0x41080
    ExchangeCareList    = 0x41082
    
    # 聊天
    AiBotSendChitChatMsg = 0x500B
    ShareObjectInChat   = 0xF001
    
    # 队伍
    CreateTeam          = 0x4C003
    ApplyJoinTeam       = 0x4C004
    QuitTeam            = 0x4C00F
    GetTeamInfo         = 0x4C01F
    
    # GM
    GMCommand           = 0x0003


# ── Protobuf 编码辅助 ──

def _varint(v: int) -> bytes:
    """编码 varint"""
    result = bytearray()
    while v > 0x7F:
        result.append((v & 0x7F) | 0x80)
        v >>= 7
    result.append(v & 0x7F)
    return bytes(result) if result else b"\x00"

def _pb_varint_field(fn: int, v: int) -> bytes:
    """protobuf varint 字段"""
    return _varint((fn << 3) | 0) + _varint(v)

def _pb_string_field(fn: int, s: str) -> bytes:
    """protobuf string 字段"""
    data = s.encode("utf-8")
    return _varint((fn << 3) | 2) + _varint(len(data)) + data

def _pb_float_field(fn: int, v: float) -> bytes:
    """protobuf float 字段"""
    return _varint((fn << 3) | 5) + struct.pack("<f", v)

def _pb_message_field(fn: int, inner: bytes) -> bytes:
    """protobuf message 字段"""
    return _varint((fn << 3) | 2) + _varint(len(inner)) + inner

def _pb_bool_field(fn: int, v: bool) -> bytes:
    """protobuf bool 字段"""
    return _varint((fn << 3) | 0) + _varint(1 if v else 0)


# ── HeadlessClient ──

@dataclass
class GameEvent:
    """游戏事件"""
    event_type: str          # packet, inject_ack, error, session
    direction: str = ""      # c2s, s2c
    method_id: int = 0
    method_name: str = ""
    payload_hex: str = ""
    payload_len: int = 0
    raw: dict = field(default_factory=dict)


class HeadlessClient:
    """Headless 游戏操作客户端"""

    def __init__(self):
        self.bridge: Optional[MitmBridge] = None
        self._events: list[GameEvent] = []
        self._events_lock = threading.Lock()
        self._last_call_id: int = 0
        self._last_result: Optional[InjectResult] = None

    # ── 连接 ──

    def connect(self, ws_url: str = "ws://127.0.0.1:18196/ws", timeout: float = 20.0) -> bool:
        """连接到 MITM Server 并等待注入就绪"""
        self.bridge = MitmBridge(ws_url)
        if not self.bridge.connect(timeout=5.0):
            print("[Client] Failed to connect to MITM Server")
            return False

        print("[Client] Waiting for Star.exe session...")
        if not self.bridge.wait_for_inject_ready(timeout=timeout):
            print("[Client] Timeout — is Star.exe running through MITM?")
            self.bridge.disconnect()
            return False

        # 设置事件回调
        self.bridge.on_packet(self._on_server_event)
        print("[Client] Ready!")
        return True

    def disconnect(self) -> None:
        if self.bridge:
            self.bridge.disconnect()
            self.bridge = None

    @property
    def is_connected(self) -> bool:
        return self.bridge is not None and self.bridge.is_ready

    # ── 事件处理 ──

    def _on_server_event(self, data: dict) -> None:
        """处理 MITM Server 推送的 packet 事件"""
        decoded = data.get("decoded", {})
        star = decoded.get("star", {})
        route = decoded.get("route", {})
        
        event = GameEvent(
            event_type=data.get("type", "packet"),
            direction=data.get("direction", ""),
            method_id=star.get("method_id", 0),
            method_name=route.get("method_name", ""),
            payload_hex=data.get("payload_preview_hex", ""),
            payload_len=data.get("payload_len", 0),
            raw=data,
        )
        
        with self._events_lock:
            self._events.append(event)

    def get_events(self, clear: bool = True) -> list[GameEvent]:
        """获取缓存的游戏事件"""
        with self._events_lock:
            events = list(self._events)
            if clear:
                self._events.clear()
        return events

    def wait_for_response(
        self, method_id: int, timeout: float = 3.0, direction: str = "s2c"
    ) -> list[GameEvent]:
        """等待特定方法的服务器响应"""
        start = time.time()
        while time.time() - start < timeout:
            events = self.get_events(clear=True)
            matching = [
                e for e in events
                if e.direction == direction  # 不精确匹配 method_id，因为响应可能不同
            ]
            if matching:
                return matching
            time.sleep(0.1)
        return []

    # ── 核心 RPC ──

    def _inject(self, method_id: int, payload_hex: str = "",
                packet_kind: str = "Request") -> InjectResult:
        """底层注入"""
        if not self.bridge or not self.bridge.is_ready:
            return InjectResult(success=False, method_id=method_id, error="not connected")
        
        result = self.bridge.inject(method_id, payload_hex, packet_kind=packet_kind)
        self._last_result = result
        self._last_call_id = result.call_id
        return result

    def _inject_request(self, method_id: int, payload: bytes = b"") -> InjectResult:
        """注入 Request (自动 hex 编码)"""
        return self._inject(method_id, payload.hex(), "Request")

    def _inject_notify(self, method_id: int, payload: bytes = b"") -> InjectResult:
        """注入 Notify"""
        return self._inject(method_id, payload.hex(), "Notify")

    # ── 游戏操作 API ──

    def req_server_time(self, client_time_ms: Optional[int] = None) -> InjectResult:
        """请求服务器时间 (0x05)"""
        if client_time_ms is None:
            client_time_ms = int(time.time() * 1000)
        payload = _pb_varint_field(1, client_time_ms)
        return self._inject_request(Methods.ReqServerTime, payload)

    def move_to(self, x: float, y: float, z: float, 
                rotation: float = 0.0, move_type: int = 1) -> InjectResult:
        """移动到指定坐标 (0x20005 NewMove)
        
        NewMove 的 protobuf 结构通常包含:
          field 1: pos (message with x, y, z)
          field 2: rotation (float)
          field 3: move_type (varint)
        """
        pos_inner = (
            _pb_float_field(1, x) +
            _pb_float_field(2, y) +
            _pb_float_field(3, z)
        )
        payload = (
            _pb_message_field(1, pos_inner) +
            _pb_float_field(2, rotation) +
            _pb_varint_field(3, move_type)
        )
        return self._inject_request(Methods.NewMove, payload)

    def use_skill(self, skill_id: int, target_id: int = 0) -> InjectResult:
        """使用技能 (0x3001)"""
        payload = _pb_varint_field(1, skill_id)
        if target_id:
            payload += _pb_varint_field(2, target_id)
        return self._inject_request(Methods.UseSkill, payload)

    def use_item(self, item_id: int, count: int = 1) -> InjectResult:
        """使用物品 (0x4001)"""
        payload = _pb_varint_field(1, item_id) + _pb_varint_field(2, count)
        return self._inject_request(Methods.UseItem, payload)

    def play_emote(self, emote_id: int) -> InjectResult:
        """播放表情 (0x0008)"""
        payload = _pb_varint_field(1, emote_id)
        return self._inject_request(Methods.PlayEmote, payload)

    def interact_with_npc(self, npc_id: int, option_id: int = 0) -> InjectResult:
        """与 NPC 交互 (0x1D006)"""
        payload = _pb_varint_field(1, npc_id)
        if option_id:
            payload += _pb_varint_field(2, option_id)
        return self._inject_request(Methods.InteractionWithNPC, payload)

    def interact(self, target_id: int, interaction_type: int = 0) -> InjectResult:
        """通用交互 (0x2F001)"""
        payload = _pb_varint_field(1, target_id) + _pb_varint_field(2, interaction_type)
        return self._inject_request(Methods.Interaction, payload)

    def dialog_callback(self, dialog_id: int, choice: int = 0) -> InjectResult:
        """对话框回调 (0x0014)"""
        payload = _pb_varint_field(1, dialog_id) + _pb_varint_field(2, choice)
        return self._inject_request(Methods.DialogCallBack, payload)

    def switch_scene(self, scene_id: int) -> InjectResult:
        """切换场景 (0x6002)"""
        payload = _pb_varint_field(1, scene_id)
        return self._inject_request(Methods.ReqSwitchScene, payload)

    def accept_quest(self, quest_id: int) -> InjectResult:
        """接受任务 (0x8004)"""
        payload = _pb_varint_field(1, quest_id)
        return self._inject_request(Methods.AcceptQuest, payload)

    def buy_shop_item(self, shop_id: int, item_id: int, count: int = 1) -> InjectResult:
        """购买商店物品 (0x29001)"""
        payload = (
            _pb_varint_field(1, shop_id) +
            _pb_varint_field(2, item_id) +
            _pb_varint_field(3, count)
        )
        return self._inject_request(Methods.BuyShopItem, payload)

    def exchange_buy(self, item_id: int, price: int, count: int = 1) -> InjectResult:
        """交易所购买 (0x41001)"""
        payload = (
            _pb_varint_field(1, item_id) +
            _pb_varint_field(2, price) +
            _pb_varint_field(3, count)
        )
        return self._inject_request(Methods.ExchangeBuyItem, payload)

    def exchange_list(self, item_id: int = 0, page: int = 0) -> InjectResult:
        """查询交易所列表 (0x41065)"""
        payload = b""
        if item_id:
            payload += _pb_varint_field(1, item_id)
        if page:
            payload += _pb_varint_field(2, page)
        return self._inject_request(Methods.ExchangeList, payload)

    def exchange_sell(self, item_id: int, price: int, count: int = 1) -> InjectResult:
        """交易所上架 (0x41067)"""
        payload = (
            _pb_varint_field(1, item_id) +
            _pb_varint_field(2, price) +
            _pb_varint_field(3, count)
        )
        return self._inject_request(Methods.ExchangeSellItem, payload)

    def send_chat(self, channel: int, message: str) -> InjectResult:
        """发送聊天消息 (0x500B AiBotSendChitChatMsg)"""
        payload = (
            _pb_varint_field(1, channel) +
            _pb_string_field(2, message)
        )
        return self._inject_request(Methods.AiBotSendChitChatMsg, payload)

    def create_team(self, target_id: int = 0) -> InjectResult:
        """创建队伍 (0x4C003)"""
        payload = b""
        if target_id:
            payload += _pb_varint_field(1, target_id)
        return self._inject_request(Methods.CreateTeam, payload)

    def quit_team(self) -> InjectResult:
        """退出队伍 (0x4C00F)"""
        return self._inject_request(Methods.QuitTeam)

    def gm_command(self, cmd: str) -> InjectResult:
        """发送 GM 命令 (0x0003)"""
        payload = _pb_string_field(1, cmd)
        return self._inject_request(Methods.GMCommand, payload)

    # ── 批量操作 ──

    def move_path(self, points: list[tuple[float, float, float]], 
                  interval: float = 0.5) -> list[InjectResult]:
        """沿路径移动"""
        results = []
        for x, y, z in points:
            result = self.move_to(x, y, z)
            results.append(result)
            time.sleep(interval)
        return results

    def cast_skill_sequence(self, skills: list[int], interval: float = 0.3) -> list[InjectResult]:
        """连续释放技能"""
        results = []
        for skill_id in skills:
            result = self.use_skill(skill_id)
            results.append(result)
            time.sleep(interval)
        return results

    # ── 状态 ──

    @property
    def last_call_id(self) -> int:
        return self._last_call_id

    @property
    def last_result(self) -> Optional[InjectResult]:
        return self._last_result


# ── REPL 交互模式 ──

def run_repl():
    """交互式 REPL"""
    client = HeadlessClient()
    
    print("=" * 55)
    print("  Star Resonance Headless Client V2")
    print("  (requires MITM Server + Star.exe running)")
    print("=" * 55)
    
    if not client.connect():
        print("\n[!] Failed to connect.")
        print("    Make sure MITM Server is running (run.bat)")
        print("    and Star.exe is connected through it.")
        return
    
    print("\nCommands:")
    print("  time          — ReqServerTime")
    print("  move X Y Z    — Move to position")
    print("  skill ID      — Use skill")
    print("  item ID [N]   — Use item")
    print("  emote ID      — Play emote")
    print("  npc ID        — Interact with NPC")
    print("  quest ID      — Accept quest")
    print("  buy S I [N]   — Buy from shop")
    print("  exbuy I P [N] — Exchange buy")
    print("  exlist [I]    — Exchange list")
    print("  exsell I P [N]— Exchange sell")
    print("  chat CH msg   — Send chat message")
    print("  team          — Create team")
    print("  gm CMD        — Send GM command")
    print("  events        — Show captured events")
    print("  status        — Show bridge status")
    print("  quit          — Exit")
    print()
    
    try:
        while True:
            try:
                line = input("SR> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            
            if not line:
                continue
            
            parts = line.split()
            cmd = parts[0].lower()
            
            try:
                if cmd == "time":
                    r = client.req_server_time()
                    print(f"  -> {'OK' if r.success else 'FAIL'}: {r}")
                    
                elif cmd == "move" and len(parts) >= 4:
                    x, y, z = float(parts[1]), float(parts[2]), float(parts[3])
                    r = client.move_to(x, y, z)
                    print(f"  -> Move to ({x}, {y}, {z}): {'OK' if r.success else r.error}")
                    
                elif cmd == "skill" and len(parts) >= 2:
                    skill_id = int(parts[1], 0)
                    r = client.use_skill(skill_id)
                    print(f"  -> UseSkill({skill_id}): {'OK' if r.success else r.error}")
                    
                elif cmd == "item" and len(parts) >= 2:
                    item_id = int(parts[1], 0)
                    count = int(parts[2], 0) if len(parts) >= 3 else 1
                    r = client.use_item(item_id, count)
                    print(f"  -> UseItem({item_id}): {'OK' if r.success else r.error}")
                    
                elif cmd == "emote" and len(parts) >= 2:
                    emote_id = int(parts[1], 0)
                    r = client.play_emote(emote_id)
                    print(f"  -> PlayEmote({emote_id}): {'OK' if r.success else r.error}")
                    
                elif cmd == "npc" and len(parts) >= 2:
                    npc_id = int(parts[1], 0)
                    r = client.interact_with_npc(npc_id)
                    print(f"  -> NPC({npc_id}): {'OK' if r.success else r.error}")
                    
                elif cmd == "quest" and len(parts) >= 2:
                    quest_id = int(parts[1], 0)
                    r = client.accept_quest(quest_id)
                    print(f"  -> AcceptQuest({quest_id}): {'OK' if r.success else r.error}")
                    
                elif cmd == "buy" and len(parts) >= 3:
                    shop_id = int(parts[1], 0)
                    item_id = int(parts[2], 0)
                    count = int(parts[3], 0) if len(parts) >= 4 else 1
                    r = client.buy_shop_item(shop_id, item_id, count)
                    print(f"  -> BuyShopItem: {'OK' if r.success else r.error}")
                    
                elif cmd == "exbuy" and len(parts) >= 3:
                    item_id = int(parts[1], 0)
                    price = int(parts[2], 0)
                    count = int(parts[3], 0) if len(parts) >= 4 else 1
                    r = client.exchange_buy(item_id, price, count)
                    print(f"  -> ExchangeBuy: {'OK' if r.success else r.error}")
                    
                elif cmd == "exlist":
                    item_id = int(parts[1], 0) if len(parts) >= 2 else 0
                    r = client.exchange_list(item_id)
                    print(f"  -> ExchangeList: {'OK' if r.success else r.error}")
                    
                elif cmd == "exsell" and len(parts) >= 3:
                    item_id = int(parts[1], 0)
                    price = int(parts[2], 0)
                    count = int(parts[3], 0) if len(parts) >= 4 else 1
                    r = client.exchange_sell(item_id, price, count)
                    print(f"  -> ExchangeSell: {'OK' if r.success else r.error}")
                    
                elif cmd == "chat" and len(parts) >= 3:
                    channel = int(parts[1], 0)
                    msg = " ".join(parts[2:])
                    r = client.send_chat(channel, msg)
                    print(f"  -> Chat: {'OK' if r.success else r.error}")
                    
                elif cmd == "team":
                    r = client.create_team()
                    print(f"  -> CreateTeam: {'OK' if r.success else r.error}")
                    
                elif cmd == "gm" and len(parts) >= 2:
                    gm_cmd = " ".join(parts[1:])
                    r = client.gm_command(gm_cmd)
                    print(f"  -> GM: {'OK' if r.success else r.error}")
                    
                elif cmd == "events":
                    events = client.get_events()
                    print(f"  {len(events)} events captured:")
                    for e in events[-20:]:  # 最近 20 个
                        print(f"    {e.direction} method=0x{e.method_id:04X} "
                              f"name={e.method_name} payload={e.payload_len}B")
                        
                elif cmd == "status":
                    if client.bridge:
                        status = client.bridge.get_status()
                        print(f"  connected={status.get('connected')}")
                        print(f"  ready={client.bridge.is_ready}")
                        print(f"  c2s={status.get('c2s_count', 0)}")
                        print(f"  s2c={status.get('s2c_count', 0)}")
                        print(f"  injected={status.get('injected_count', 0)}")
                        
                elif cmd == "quit":
                    break
                    
                else:
                    print(f"  Unknown command: {cmd}")
                    
            except ValueError as e:
                print(f"  Invalid argument: {e}")
            except Exception as e:
                print(f"  Error: {e}")
                
    finally:
        client.disconnect()
        print("\nDisconnected.")


if __name__ == "__main__":
    run_repl()
