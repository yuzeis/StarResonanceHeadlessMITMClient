"""
Star进程 Token 提取器 — 直接从内存搜索，无需 MITM/WinDivert

原理:
  Star.exe 启动后，MSDK 获取 token 并构建 LoginRequest
  LoginRequest protobuf 中包含明文 token (32位hex)
  在 Star.exe 进程内存中搜索该模式即可提取

用法:
  python star_token_extract.py
  (需要 Star.exe 正在运行)

此方案不需要:
  - MITM Server
  - WinDivert (管理员权限)
  - 网络拦截
"""

import ctypes, re, struct, subprocess, time, sys
from ctypes import wintypes
from pathlib import Path

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

def get_star_pid():
    r = subprocess.run(['tasklist','/fi','imagename eq Star.exe','/fo','csv','/nh'],
                      capture_output=True, text=True, shell=True)
    for line in r.stdout.strip().split('\n'):
        parts = line.replace('"','').split(',')
        if len(parts) >= 2:
            try: return int(parts[1])
            except: pass
    return 0

class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p),("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD),("RegionSize", ctypes.c_size_t),
                ("State", wintypes.DWORD),("Protect", wintypes.DWORD),("Type", wintypes.DWORD)]

def extract_token(pid, timeout=120):
    """从Star.exe进程内存中搜索token"""
    print(f"[*] Opening Star.exe (PID={pid})...")
    handle = kernel32.OpenProcess(0x0010|0x0400, False, pid)
    if not handle:
        print(f"[!] OpenProcess failed: {ctypes.get_last_error()}")
        return None
    
    print(f"[*] Scanning memory for Login token...")
    addr = 0
    regions = 0
    deadline = time.time() + timeout
    
    while time.time() < deadline:
        mbi = MBI()
        if kernel32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        if mbi.State == 0x1000 and mbi.Protect in (4,2) and 1000 < mbi.RegionSize < 50*1024*1024:
            try:
                buf = ctypes.create_string_buffer(mbi.RegionSize)
                br = ctypes.c_size_t(0)
                if kernel32.ReadProcessMemory(handle, mbi.BaseAddress, buf, mbi.RegionSize, ctypes.byref(br)):
                    data = buf.raw[:br.value]
                    # 搜索 LoginRequest protobuf 模式
                    # token是32位hex，周围有openId(数字串)和areaIdToken(base64)
                    for m in re.finditer(rb'([0-9A-F]{32})', data):
                        token = m.group().decode()
                        if sum(c.isalpha() for c in token) > 8:  # 至少9个字母
                            ctx_start = max(0, m.start()-100)
                            ctx = data[ctx_start:m.end()+100]
                            # 在附近搜索openId
                            openid_m = re.search(rb'(\d{15,25})', ctx)
                            if openid_m:
                                openid = openid_m.group(1).decode()
                                real_addr = mbi.BaseAddress + m.start()
                                print(f"\n[+] TOKEN FOUND at 0x{real_addr:016X}:")
                                print(f"    openId: {openid}")
                                print(f"    token:  {token}")
                                kernel32.CloseHandle(handle)
                                return {"open_id": openid, "token": token}
            except: pass
            regions += 1
            if regions % 200 == 0:
                elapsed = time.time() - (deadline - timeout)
                print(f"  scanned {regions} regions ({elapsed:.0f}s)...")
        addr += mbi.RegionSize
        if addr > 0x7FFFFFFFFFFF: break
    
    kernel32.CloseHandle(handle)
    print(f"[!] Token not found in {regions} regions")
    return None


def main():
    print("=" * 50)
    print("  Star.exe Token Extractor (No MITM)")
    print("=" * 50)
    
    pid = get_star_pid()
    if not pid:
        print("[!] Star.exe is not running!")
        print("    Please start the game through WeGame first.")
        return 1
    
    print(f"[*] Star.exe PID: {pid}")
    result = extract_token(pid, timeout=120)
    
    if result:
        path = Path(__file__).resolve().parent / "AccountKeyTest.txt"
        path.write_text(f"""# Star Resonance Token — Extracted from memory
# Captured: {time.strftime('%Y-%m-%d %H:%M:%S')}

[LoginRequest]
openId = {result['open_id']}
token = {result['token']}

[Notes]
- Valid for ~30 minutes
""", encoding='utf-8')
        print(f"\n[+] Token saved to: {path}")
        return 0
    return 1

if __name__ == "__main__":
    sys.exit(main())
