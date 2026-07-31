"""
全自动 WeGame 账号切换 — 内存 UIN 覆写法

原理:
  WeGame 在内存中存储当前活跃账号的 UIN (QQ号)
  GetLastLoginedUin 可以读取它
  通过搜索并覆写内存中的 UIN 值来切换账号
  
  此方法不需要定位函数地址，只需:
  1. 读取当前 UIN (通过调用 GetLastLoginedUin 或搜索内存)
  2. 在内存中找到存储 UIN 的位置
  3. 覆写为新 UIN
  4. Star.exe 启动后 MSDK 从新 UIN 获取 token

用法:
  python injector.py --list-uins    # 列出内存中所有可能的UIN
  python injector.py --switch 新QQ号  # 切换账号
"""

import ctypes
from ctypes import wintypes
import struct
import re
import sys
import os
import subprocess
import time

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
PROCESS_ALL_ACCESS = 0x1F0FFF
PAGE_READWRITE = 0x04
MEM_COMMIT = 0x1000


def get_wegame_pid():
    r = subprocess.run(['tasklist','/fi','imagename eq wegame.exe','/fo','csv','/nh'],
                      capture_output=True, text=True, shell=True)
    for line in r.stdout.strip().split('\n'):
        parts = line.replace('"','').split(',')
        if len(parts) >= 2:
            try: return int(parts[1])
            except: pass
    return 0


class MemScanner:
    def __init__(self, pid):
        self.pid = pid
        self.handle = None
    
    def open(self):
        self.handle = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, self.pid)
        return bool(self.handle)
    
    def close(self):
        if self.handle:
            kernel32.CloseHandle(self.handle)
    
    def search_uin(self, uin: int) -> list:
        """在内存中搜索指定UIN值（作为DWORD/string）"""
        found = []
        uin_bytes_le = struct.pack('<I', uin)  # little-endian DWORD
        uin_str = str(uin).encode('ascii')     # ASCII string
        
        class MBI(ctypes.Structure):
            _fields_ = [("BaseAddress", ctypes.c_void_p),("AllocationBase", ctypes.c_void_p),
                        ("AllocationProtect", wintypes.DWORD),("RegionSize", ctypes.c_size_t),
                        ("State", wintypes.DWORD),("Protect", wintypes.DWORD),("Type", wintypes.DWORD)]
        
        addr = 0
        while True:
            mbi = MBI()
            if kernel32.VirtualQueryEx(self.handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
                break
            if mbi.State == MEM_COMMIT and mbi.Protect in (4,2) and 100 < mbi.RegionSize < 10*1024*1024:
                buf = ctypes.create_string_buffer(mbi.RegionSize)
                br = ctypes.c_size_t(0)
                if kernel32.ReadProcessMemory(self.handle, mbi.BaseAddress, buf, mbi.RegionSize, ctypes.byref(br)):
                    data = buf.raw[:br.value]
                    # 搜索 DWORD
                    off = 0
                    while True:
                        off = data.find(uin_bytes_le, off)
                        if off == -1: break
                        real_addr = mbi.BaseAddress + off
                        # 读取上下文
                        ctx_start = max(0, off-20)
                        ctx = data[ctx_start:off+20]
                        found.append({
                            'addr': real_addr,
                            'format': 'dword',
                            'context': ctx.hex()
                        })
                        off += 1
                        if len(found) >= 20: break
                    # 搜索 ASCII
                    off = 0
                    while True:
                        off = data.find(uin_str, off)
                        if off == -1: break
                        real_addr = mbi.BaseAddress + off
                        ctx_start = max(0, off-20)
                        ctx = data[ctx_start:off+20]
                        found.append({
                            'addr': real_addr,
                            'format': 'string',
                            'context': ctx[:60].hex()
                        })
                        off += 1
                        if len(found) >= 30: break
            addr += mbi.RegionSize
            if addr > 0x7FFFFFFF: break
        return found
    
    def read_u32(self, addr):
        buf = ctypes.create_string_buffer(4)
        br = ctypes.c_size_t(0)
        if kernel32.ReadProcessMemory(self.handle, addr, buf, 4, ctypes.byref(br)):
            return struct.unpack('<I', buf.raw[:4])[0]
        return None
    
    def write_u32(self, addr, value):
        data = struct.pack('<I', value)
        bw = ctypes.c_size_t(0)
        return kernel32.WriteProcessMemory(self.handle, addr, data, 4, ctypes.byref(bw))
    
    def find_current_uin_candidates(self) -> list:
        """查找可能是当前活跃UIN的内存位置
        
        策略: 搜索5-11位数字（QQ号范围10000-99999999999）
        """
        candidates = []
        class MBI(ctypes.Structure):
            _fields_ = [("BaseAddress", ctypes.c_void_p),("AllocationBase", ctypes.c_void_p),
                        ("AllocationProtect", wintypes.DWORD),("RegionSize", ctypes.c_size_t),
                        ("State", wintypes.DWORD),("Protect", wintypes.DWORD),("Type", wintypes.DWORD)]
        
        addr = 0
        while True:
            mbi = MBI()
            if kernel32.VirtualQueryEx(self.handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
                break
            if mbi.State == MEM_COMMIT and mbi.Protect in (4,2) and 100 < mbi.RegionSize < 5*1024*1024:
                buf = ctypes.create_string_buffer(mbi.RegionSize)
                br = ctypes.c_size_t(0)
                if kernel32.ReadProcessMemory(self.handle, mbi.BaseAddress, buf, mbi.RegionSize, ctypes.byref(br)):
                    data = buf.raw[:br.value]
                    text = data.decode('ascii', errors='ignore')
                    # 搜索5-11位数字
                    for m in re.finditer(r'\b(\d{5,11})\b', text):
                        val = int(m.group(1))
                        # 过滤掉不是QQ号范围的值
                        if 10000 <= val <= 4000000000:
                            addr_found = mbi.BaseAddress + m.start()
                            # 检查值是否作为DWORD存在
                            dword_val = struct.pack('<I', val)
                            candidates.append({
                                'uin': val,
                                'addr': addr_found,
                                'format': 'string',
                            })
            addr += mbi.RegionSize
            if addr > 0x7FFFFFFF: break
        return candidates


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    
    pid = get_wegame_pid()
    if not pid:
        print("[!] WeGame not running")
        return
    
    scanner = MemScanner(pid)
    if not scanner.open():
        print("[!] Cannot open WeGame process (admin required)")
        return
    
    cmd = sys.argv[1]
    
    if cmd == "--list-uins":
        print("[*] Scanning WeGame memory for UINs...")
        candidates = scanner.find_current_uin_candidates()
        # 去重并按频率排序
        from collections import Counter
        uin_counts = Counter(c['uin'] for c in candidates)
        print(f"\nFound {len(uin_counts)} unique UINs:")
        for uin, count in uin_counts.most_common(20):
            print(f"  {uin} ({count} occurrences)")
    
    elif cmd == "--switch" and len(sys.argv) >= 3:
        new_uin = int(sys.argv[2])
        print(f"[*] Searching for current UIN in WeGame memory...")
        
        # 首先列出所有可能的UIN
        candidates = scanner.find_current_uin_candidates()
        from collections import Counter
        uin_counts = Counter(c['uin'] for c in candidates)
        
        # 最常见的UIN很可能是当前活跃的
        if uin_counts:
            current_uin = uin_counts.most_common(1)[0][0]
            print(f"[*] Detected current UIN: {current_uin}")
            print(f"[*] Searching for {current_uin} as DWORD...")
            
            locations = scanner.search_uin(current_uin)
            writable = [l for l in locations if l['format'] == 'dword']
            print(f"  Found {len(writable)} DWORD locations")
            
            # 尝试覆写（先只覆写一个，看效果）
            if writable:
                loc = writable[0]
                print(f"[*] Attempting write at 0x{loc['addr']:08X}...")
                if scanner.write_u32(loc['addr'], new_uin):
                    print(f"[+] Wrote {new_uin} successfully!")
                    # 验证
                    val = scanner.read_u32(loc['addr'])
                    print(f"[*] Verify: value at 0x{loc['addr']:08X} = {val}")
                else:
                    print(f"[-] Write failed (memory may be protected)")
        else:
            print("[!] No UINs found in WeGame memory")
    
    scanner.close()


if __name__ == "__main__":
    main()
