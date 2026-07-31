r"""
全自动多账号 Token 采集器 v2

架构: 账号池 → WeGame TAS切换 → Star.exe → MITM截获 → token池

自动化层次:
  Level 1 [完全自动]: 账号已在WeGame TAS缓存中，脚本自动切换
  Level 2 [半自动]:   手动在WeGame中预登录所有账号，脚本自动启停Star.exe
  Level 3 [手动]:     每次手动切换WeGame → 回车 → 自动截获

策略: 优先Level 1，回退到Level 2/3

实现原理:
  - WeGame的TAS(腾讯账号系统)缓存了登录过的QQ号
  - MSDKTasCacheTools::FilterAccounts 可以列出缓存账号
  - MSDKTas::AutoLogin(uin) 可以用缓存凭据登录指定账号
  - 通过直接读写TAS缓存文件来控制当前活跃账号

TAS缓存位置推测:
  - 注册表: HKCU\Software\Tencent\TAS\
  - 文件: %APPDATA%\Tencent\TAS\ 或 游戏目录\MSDK\
  - 加密存储，需要MSDKTasCacheTools来解析

当前实现: Level 2/3 (等待Level 1的TAS缓存位置确认)
"""

import json
import os
import re
import sys
import time
import signal
import threading
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List

import websocket

# ── 配置 ──
MITM_WS_URL = "ws://127.0.0.1:18196/ws"
STAR_EXE = r"F:\Program Files\星痕共鸣(2001991)\Star.exe"
STAR_DIR = os.path.dirname(STAR_EXE)
OUTPUT_DIR = Path(__file__).resolve().parent / "tokens"

SVC_GRPC_CHARACTOR = 0x4979F6D5
METHOD_LOGIN = 0x01


@dataclass
class AccountToken:
    """单个账号的 token"""
    open_id: str = ""
    token: str = ""
    account_label: str = ""
    captured_at: float = 0.0


class TokenSniffer:
    """WebSocket监听器，从MITM Server截获Login token"""

    def __init__(self):
        self.ws: Optional[websocket.WebSocketApp] = None
        self._connected = False
        self._captured = threading.Event()
        self._result: Optional[AccountToken] = None

    def connect(self, timeout=10.0) -> bool:
        self.ws = websocket.WebSocketApp(
            MITM_WS_URL,
            on_open=lambda ws: setattr(self, '_connected', True),
            on_message=lambda ws, msg: self._handle(msg),
            on_error=lambda ws, e: None,
            on_close=lambda ws, c, m: setattr(self, '_connected', False),
        )
        t = threading.Thread(target=self.ws.run_forever, daemon=True)
        t.start()
        deadline = time.time() + timeout
        while not self._connected and time.time() < deadline:
            time.sleep(0.1)
        return self._connected

    def _handle(self, message: str):
        try:
            data = json.loads(message)
        except json.JSONDecodeError:
            return
        if data.get("type") != "event":
            return
        d = data.get("decoded", {}).get("star", {})
        if data.get("direction") == "c2s" and \
           d.get("service_uuid") == SVC_GRPC_CHARACTOR and \
           d.get("method_id") == METHOD_LOGIN:
            self._extract(data.get("payload_preview_hex", ""))

    def _extract(self, payload_hex: str):
        try:
            payload = bytes.fromhex(payload_hex)
        except ValueError:
            return
        text = payload.decode("ascii", errors="ignore")
        om = re.search(r"(\d{15,25})", text)
        tm = re.search(r"([0-9A-Fa-f]{32})", text)
        if om and tm:
            self._result = AccountToken(
                open_id=om.group(1),
                token=tm.group(1).upper(),
                captured_at=time.time(),
            )
            self._captured.set()

    def sniff(self, timeout=60.0) -> Optional[AccountToken]:
        self._captured.clear()
        self._result = None
        if self._captured.wait(timeout=timeout):
            return self._result
        return None

    def disconnect(self):
        if self.ws:
            self.ws.close()


class StarController:
    """Star.exe 进程控制器"""

    @staticmethod
    def kill():
        subprocess.run(["taskkill", "/f", "/im", "Star.exe"],
                       capture_output=True, shell=True)

    @staticmethod
    def start():
        subprocess.Popen([STAR_EXE], cwd=STAR_DIR,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @staticmethod
    def is_running() -> bool:
        r = subprocess.run(["tasklist", "/fi", "imagename eq Star.exe", "/nh"],
                          capture_output=True, text=True, shell=True)
        return "Star.exe" in r.stdout


class TASAutoSwitcher:
    """
    TAS账号自动切换器
    
    Level 1 实现: 
      如果TAS缓存文件可读写，直接修改活跃账号
      见 _find_tas_cache() 和 switch_account()
    
    Level 2 回退:
      使用WeGame命令行或进程注入
    """

    def __init__(self):
        self._accounts: List[str] = []
        self._cache_path: Optional[Path] = None

    def discover_accounts(self) -> List[str]:
        """发现TAS缓存中的所有账号"""
        # TAS缓存通常在:
        # 1. 注册表 HKCU\Software\Tencent\TAS\Accounts
        # 2. 游戏目录下 .tas 或 cache 文件
        # 尝试搜索
        candidates = []

        # 尝试读取注册表
        import winreg
        for hive, key in [(winreg.HKEY_CURRENT_USER, r"Software\Tencent\TAS"),
                          (winreg.HKEY_CURRENT_USER, r"Software\Tencent\QQProtect")]:
            try:
                with winreg.OpenKey(hive, key) as k:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(k, i)
                            if "uin" in name.lower() or "account" in name.lower():
                                candidates.append(str(value))
                            i += 1
                        except OSError:
                            break
            except OSError:
                pass

        self._accounts = candidates
        return candidates

    def switch_account(self, uin: str) -> bool:
        """切换到指定账号
        
        Level 1: 直接修改TAS缓存
        Level 2: 待实现 (WeGame IPC/UI自动化)
        """
        print(f"  [TAS] Switching to account: {uin}")
        # TODO: 实现实际的TAS账号切换
        # 可能需要调用MSDKTasCacheTools::CacheUinInList 或修改缓存文件
        return False

    def is_ready(self) -> bool:
        return len(self._accounts) > 0


def save_token(account: AccountToken, index: int):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUTPUT_DIR / f"Account_{index}_{account.open_id[:8]}.txt"
    path.write_text(f"""# Star Resonance Token
# Account: #{index} ({account.account_label})
# openId:  {account.open_id}
# token:   {account.token}
# Captured: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(account.captured_at))}
# Expires:  ~30 minutes
""", encoding="utf-8")
    return path


def main():
    print("=" * 55)
    print("  Multi-Account Auto Token Collector v2")
    print("=" * 55)

    # 1. 连接 MITM Server
    sniffer = TokenSniffer()
    if not sniffer.connect():
        print("[!] MITM Server not reachable. Start run.bat first.")
        return 1
    print("[*] Connected to MITM Server")

    # 2. 尝试发现TAS账号
    tas = TASAutoSwitcher()
    accounts = tas.discover_accounts()

    if accounts:
        print(f"[*] Found {len(accounts)} cached accounts: {accounts}")
        print("[*] Level 1: TAS auto-switch mode")
        auto_mode = True
    else:
        print("[!] No TAS accounts found (Level 1 unavailable)")
        print("[*] Level 2: Manual WeGame switch + auto Star.exe")
        try:
            n = int(sys.argv[1]) if len(sys.argv) > 1 else 1
        except ValueError:
            n = 1
        accounts = [f"Manual_{i}" for i in range(1, n + 1)]
        auto_mode = False

    # 3. 主循环
    collected = 0
    for i, uin in enumerate(accounts, 1):
        print(f"\n{'='*40}")
        print(f"  Account {i}/{len(accounts)}: {uin}")
        print(f"{'='*40}")

        # 切换账号
        if auto_mode:
            if not tas.switch_account(uin):
                print("  TAS switch failed, falling back to manual")
                auto_mode = False

        if not auto_mode:
            if accounts[0].startswith("Manual_"):
                print(f"  [>] Switch WeGame to account #{i}, then press Enter...")
            else:
                print(f"  [>] On WeGame, switch to '{uin}', then press Enter...")
            input()

        # 重启 Star.exe
        StarController.kill()
        time.sleep(2)
        print(f"  [*] Starting Star.exe...")
        StarController.start()

        # 等待 token
        print(f"  [*] Waiting for token...")
        token = sniffer.sniff(timeout=60.0)

        StarController.kill()

        if token:
            token.account_label = uin
            path = save_token(token, i)
            collected += 1
            print(f"  [+] Saved: {path.name}")
            print(f"      openId={token.open_id}")
            print(f"      token={token.token[:16]}...")
        else:
            print(f"  [-] Timeout - no token captured")

    sniffer.disconnect()
    print(f"\n[*] Done. {collected}/{len(accounts)} tokens saved to {OUTPUT_DIR}")
    return 0 if collected > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
