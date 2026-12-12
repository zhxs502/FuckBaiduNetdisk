# 取证记录 — 百度网盘在 Windows 上的注入与拉起面

**采集时间**：2026-12-12 20:38–21:20（本地时间，UTC+8）
**采集机器**：Windows 10 Pro 19045
**安装路径**：`D:\apps\BaiduNetdisk`（非默认路径）
**采集方式**：PowerShell 只读查询 + `explorer.exe` 活体模块枚举 + PE 字符串提取
**签名主体**：`Beijing Duyou Science and Technology Co.`（度友，百度全资子公司）— 四份关键二进制验签全部 `Valid`

> 说明：本文件里所有内容都是**本机实测**，不是推测。凡是推断的地方会明确标「推断」。

---

## 1. 注入点：explorer 必加载的覆盖图标 handler

覆盖图标 handler（`ShellIconOverlayIdentifiers`）与右键菜单 handler 不同：explorer **必须**在枚举文件时把它们全部加载进自己的地址空间，才能画出覆盖角标。这决定了「打开文件夹 → DLL 进 explorer」是设计行为，不是偶发。

实测：**10 个 explorer 实例，全部加载了 `YunShellExtV164.dll`**，其中主实例还额外加载 `YunShellCommand64.dll`（`sysres\`）。当时**百度网盘本体没有任何进程在运行**。

重启 explorer 后（20:47:59 新进程 PID 1824），模块立刻再次出现 —— 与文件夹内容、与网盘是否运行都无关。

### 注册的 7 个覆盖图标槽位

注意键名里的 **6 个前导空格**：

```
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers
  "      .WorkspaceExt0" -> {C568C78A-652C-425B-8E6B-FFA73043302D}   lead-spaces=6
  "      .WorkspaceExt1" -> {2A6FE247-5DA3-4732-9626-77820518FD77}   lead-spaces=6
  "      .WorkspaceExt2" -> {FF895810-293B-464A-93F2-82D11E07EEC8}   lead-spaces=6
  "      .WorkspaceExt3" -> {D8BE1E70-244A-46F0-BC5B-077D5F29EED8}   lead-spaces=6
  "      .WorkspaceExt4" -> {7FAAC51E-19C2-4E2D-B598-A8D32E45BA48}   lead-spaces=6
  "      .WorkspaceExt5" -> {2433C980-3DAB-43CA-99EB-01D5771054D0}   lead-spaces=6
  "      .WorkspaceExt6" -> {AA931BEA-7353-4F4C-821F-6DC922AA3C77}   lead-spaces=6
```

同机其余覆盖图标（对照组）：

```
  "EnhancedStorageShell" -> {D9144DCD-...}   lead-spaces=0
  "Offline Files"        -> {4E77131D-...}   lead-spaces=0
```

Windows 只使用按名字排序的前 15 个覆盖图标槽位。空格前缀让这 7 个排到最前面，结果是：**占掉近一半槽位，同时把第三方（OneDrive / svn / 坚果云等）挤到后面甚至挤没。** 这不是功能需要，是卡位。

## 2. CLSID 全表

| CLSID | 注册名 | 服务器 |
|---|---|---|
| `{6D85624F-305A-491d-8848-C1927AA0D790}` | `YunShellExtContextMenu` | `YunShellExtV164.dll` |
| `{2433C980-3DAB-43CA-99EB-01D5771054D0}` | `WorkspaceOverlayIconHalfSync` | `YunShellExtV164.dll` |
| `{2A6FE247-5DA3-4732-9626-77820518FD77}` | `WorkspaceOverlayIconOK` | `YunShellExtV164.dll` |
| `{7FAAC51E-19C2-4E2D-B598-A8D32E45BA48}` | `WorkspaceOverlayIconLocal` | `YunShellExtV164.dll` |
| `{AA931BEA-7353-4F4C-821F-6DC922AA3C77}` | `WorkspaceOverlayIconPause` | `YunShellExtV164.dll` |
| `{C568C78A-652C-425B-8E6B-FFA73043302D}` | `WorkspaceOverlayIconError` | `YunShellExtV164.dll` |
| `{D8BE1E70-244A-46F0-BC5B-077D5F29EED8}` | `WorkspaceOverlayIconCloud` | `YunShellExtV164.dll` |
| `{FF895810-293B-464A-93F2-82D11E07EEC8}` | `WorkspaceOverlayIconSync` | `YunShellExtV164.dll` |
| `{499C8928-90D7-411D-8DBD-E35B92529123}` | `baidunetdisk` | `sysres\YunShellCommand64.dll` |
| `{679F137C-3162-45da-BE3C-2F9C3D093F64}` | `百度网盘`（命名空间 / FolderShortcut） | `shdocvw.dll` + `Shell\Open\Command` |
| `{8DCE7B6C-C3B9-4efd-9CC6-2D9F938B4A06}` | （32 位 COM） | `npYunWebDetect.dll` |

上述 8 个 64 位 CLSID 在 `HKLM\SOFTWARE\Classes\WOW6432Node\CLSID` 下**各有一份 32 位镜像**，指向 `YunShellExtV1.dll`。也就是说 32 位程序里右键文件，走的也是它。

## 3. 右键菜单与命名空间

```
HKLM\SOFTWARE\Classes\*\shellex\ContextMenuHandlers\YunShellExt          -> {6D85624F-...}
HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers\YunShellExt  -> {6D85624F-...}
```

命名空间项（未挂在标准 `NameSpace` 下，属游离注册，双击图标即 `BaiduNetdisk.exe -diskopen`）：

```
HKCU\Software\Classes\CLSID\{679F137C-3162-45da-BE3C-2F9C3D093F64}
  (Default)                  = 百度网盘
  InfoTip                    = 双击运行百度网盘
  InprocServer32             = %SystemRoot%\system32\shdocvw.dll
  Instance\InitPropertyBag\Target = D:\apps\BaiduNetdisk\
  Shell\Open\Command         = D:\apps\BaiduNetdisk\BaiduNetdisk.exe -diskopen
  ShellFolder\Attributes     = 0x48800108
  ShellFolder\PinToNameSpaceTree / QueryForOverlay / wantsFORPARSING = (空值)
```

## 4. 自启与拉起

```
HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
  BaiduYunDetect  = "D:\apps\BaiduNetdisk\YunDetectService.exe"
  BaiduYunGuanjia = "D:\apps\BaiduNetdisk\BaiduNetdisk.exe" AutoRun

服务 BaiduNetdiskUtility = "D:\apps\BaiduNetdisk\YunUtilityService.exe"（Manual / Stopped）
```

`YunDetectService.exe` 的字符串里可直接读到它干的事：

```
CDetectHttpsService::Start http server 已启动 端口[%d]
CreateProcessW
"%s" -start "%s"
Start Process Url Protocol %s
BaiduNetdisk.exe
```

即：起一个本地 HTTPS 服务当「拉起总线」，收到 URL Protocol 或服务请求就去 `CreateProcess` 网盘本体。2025-09 公开的「百度网盘本地端口命令执行」（看雪有分析）落点就是这个服务。

## 5. 命令执行侧

`sysres\YunShellCommand64.dll` 的符号与字符串：

```
D:\pipeLine\workspace\...\YunShellCommand\CommandManager.cpp
CreateProcessW
wil/resource.h
（内置 SQLite —— "DISTINCT aggregates must have exactly one argument" 等错误串）
```

配合 `YunShellExtV164.dll` 里的 `ShellFolderViewCBHandler` / `IShellFolderViewCB`（文件夹视图回调，导航时被调用），构成「在 explorer 里决定要不要起进程」的完整链路。

**未复现的部分**：网盘本体未运行时，连续打开 6 次文件夹，进程监控未捕获任何百度进程创建。所以「打开文件夹就自动拉起进程」这一条，本机只证到 *DLL 必注入 + 拉起通道就位*，没有证到 *自动触发*。

## 6. 安装目录权限

```
D:\apps\BaiduNetdisk
  BUILTIN\Administrators        FullControl
  NT AUTHORITY\SYSTEM           FullControl
  NT AUTHORITY\Authenticated Users   Modify, Synchronize     <-- 任何本机用户可写
  BUILTIN\Users                 ReadAndExecute
```

被注入进 explorer 的 DLL 就躺在这么个目录里。任何本机用户都能把它换成自己的同名 DLL，等下一个高权限用户登录，对方的 explorer 就会加载它 —— 同机提权/代码执行。**这跟百度自己的签名是否有效无关，坏在目录权限。**

## 7. 文件指纹（SHA256 前 32 位）

```
19BA0863B4E8BA5F83CA13F11DA05654  2912752  YunShellExtV164.dll   (8.5.2.106)
509A2EF44DCFBCE7654C5CB097985956  2394608  YunShellExtV1.dll     (32 位镜像)
44CFEBD936689332C0EDB9B872874EE6  1830896  YunShellExt.dll
ABA8F2079B66C1E63B8BE501E03307F5  2380784  YunShellExt64.dll
4A256DC3C0B242FA68CCE17F9E51C08D  1345008  sysres\YunShellCommand64.dll
2233749C2282C1ED265B99FCD3C83B51  1121264  sysres\YunShellCommand.dll
EF38B0B7EE8FF686A47D08C7B10F136B  1246704  sysres\YunShellThumnail64.dll
3548B30825187CA6179DB9B131E04BC3  1046000  sysres\YunShellThumnail.dll
```

（采集时已按本工具逻辑改名，故实际文件名为 `*.disabled`；内容不变。）

## 8. 一个没弄明白的东西

安装目录根部有个 **0 字节的 `cmd.exe`**，创建时间 `2026-06-24 22:06:52`，与目录里 `browserres\`、`module\` 的更新时间同一时刻。

```
D:\apps\BaiduNetdisk\cmd.exe   0 bytes   Archive   2026-06-24 22:06:52
```

作用不明。可能是更新解包残留，也可能是刻意的同名占位（阻止某些 DLL/EXE 搜索顺序劫持，或反过来做诱导）。**标记为「不确定」，不下结论。**

## 9. 处置记录

| 时间 | 动作 | 结果 |
|---|---|---|
| 20:38 | 初次探测，活体模块枚举 | 10/10 explorer 被注入 |
| 20:44 | 打开文件夹 ×6，进程监控 50s | 无百度进程创建（本体未运行） |
| 21:04 | 第一次 `-Remove`（UAC 提权） | CLSID 已删；覆盖图标/右键菜单未删（脚本 bug） |
| 21:08 | 第二次 `-Remove` | 修正路径归一化 |
| 21:16 | 第三次 `-Remove` | 清理「CLSID 已删导致引用键隐身」的孤儿键 |
| 21:20 | 复查 | **0 命中**：覆盖图标、右键菜单、命名空间、Run、CLSID 全清；服务 Disabled；7 个 DLL 已改名 `.disabled`；explorer 内无残留模块 |

发现的脚本 bug（已修）值得记一笔，因为它反映了一个真实特性：

1. `Get-ChildItem` 返回 `HKEY_LOCAL_MACHINE\...`，而 `Remove-Item` 只认 `HKLM:\...`，路径不归一化会**静默跳过**。
2. 先删 CLSID、再扫引用它的键时，解析不到 DLL 路径 → 那些键变成**隐形残留**，占着槽位但扫不出来。必须补「按名字认领 + CLSID 已死判定」。

原始注册表导出（移除前状态）见 `evidence-original-state/`，共 28 个 `.reg` 和一份 `scan-before.json`。
