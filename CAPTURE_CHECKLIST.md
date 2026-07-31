# 抓包操作清单 — 触发 3 个 Unresolved WorldProxy 方法

## 环境状态 ✅
- dumpcap: Wireshark 4.6.5 (接口 4 = 以太网)
- scapy: 2.7.0
- 分析脚本: analyze_login_capture.py / build_rpc_method_map.py / diff_analyze.py

---

## 目标方法 & 推测触发方式

### 1. 0x3003 — category 0x30 (角色状态), 无 payload
推测：**复活确认 / BeRevived**
触发方式：让角色死亡后复活（找高级怪被打死 → 等待复活/使用复活道具）

### 2. 0x6012 — category 0x60 (场景), field1 varint=9
推测：**场景层切换 / SwitchSceneLayer 相关**
触发方式：切换场景线路（打开场景线路界面 → 切换到其他线路）

### 3. 0x20005 — category 0x200, 位置向量+时间戳
推测：**家园/社区 位置同步**
触发方式：进入家园/社区 → 移动家具 → 保存布局

---

## 操作步骤

### 步骤 1: 启动抓包
打开 **管理员 PowerShell**，执行：
```powershell
cd D:\StarResonanceResearch

powershell -File runtime_observe\start_packet_capture.ps1 `
    -Interface "4" `
    -DurationSeconds 600 `
    -RunId "gameplay_hunt_20260525"
```
> 抓包会持续 10 分钟，文件保存在 `runtime_observe\logs\`

### 步骤 2: 触发目标方法（在抓包期间）

按顺序执行以下操作：

**A. 触发 0x3003（复活类）：**
1. 传送到有高级怪物的区域
2. 让角色被打死
3. 等待复活 / 点击复活按钮

**B. 触发 0x6012（场景切换类）：**
1. 打开菜单 → 场景线路（Scene Line）
2. 切换到另一条线路
3. 等待加载完成

**C. 触发 0x20005（家园位置类）：**
1. 进入家园 / 社区 (Community / Homeland)
2. 进入编辑模式 → 移动任意家具
3. 保存布局并退出编辑模式

**D. 额外操作（提高覆盖率）：**
- 打开交易所 / 商城
- 进入副本
- 使用任意技能
- 切换角色状态

### 步骤 3: 验证抓包
抓包结束后检查文件：
```powershell
dir runtime_observe\logs\*gameplay_hunt_20260525*
```

### 步骤 4: 运行差分分析
```powershell
python runtime_observe\diff_analyze.py `
    --new-pcap runtime_observe\logs\login_capture_gameplay_hunt_20260525_00001_20260525xxxxxx.pcapng
```
> 注意：pcapng 文件名包含时间戳，请替换为实际文件名

输出：
- `runtime_observe\diff_analysis_output\diff_report.md` — 可读报告
- `runtime_observe\diff_analysis_output\diff_new_methods.json` — JSON 数据

---

## 简化版（如果只想快速测试）

```powershell
# 终端1：启动抓包
powershell -File runtime_observe\start_packet_capture.ps1 -Interface "4" -DurationSeconds 300 -RunId "quick_test"

# 打开游戏，正常登录
# → 在游戏里：死亡复活一次 + 切换场景线一次 + 进家园移动家具一次

# 抓包结束后，运行分析
python runtime_observe\diff_analyze.py --new-pcap runtime_observe\logs\login_capture_quick_test_*.pcapng
```
