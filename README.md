# FuckBaiduNetdisk

把百度网盘往 Windows 资源管理器里塞的东西**找出来、列成清单、拆掉**，全程可回滚。

只做三件事：探测 → 备份 → 移除。不做别的。

---

## 它到底塞了什么

一句话：**它注册了覆盖图标 handler，而覆盖图标是 explorer 必须加载的**——所以只要打开任何文件夹（甚至只是登进桌面），`YunShellExtV164.dll` 就进了 `explorer.exe` 的地址空间。网盘本体一个进程都没运行时，它照样在里面。

再加上：

| 手法 | 具体做法 | 为什么恶心 |
|---|---|---|
| 覆盖图标抢占 | 7 个键名都是 `"      .WorkspaceExt0"`——**6 个前导空格 + 点号前缀** | Windows 按名字排序只取前 15 个槽位，空格排最前。它一人占 7 个，把 OneDrive / svn / 坚果云挤没，还保证自己永远被加载 |
| 右键菜单注入 | `YunShellExt` → `{6D85624F}` 挂在 `*` 和 `Directory` 上 | 右键任何文件/文件夹都过它 |
| 命名空间项 | `{679F137C}`「双击运行百度网盘」→ `BaiduNetdisk.exe -diskopen` | 双击即拉起本体 |
| 命令执行器 | `sysres\YunShellCommand64.dll`（`CommandManager.cpp` + `CreateProcessW`，还捆了个 sqlite） | 真正会 CreatorProcess 的一侧 |
| 本地 HTTPS 服务 | `YunDetectService.exe`，`CDetectHttpsService` 起本地端口 + URL Protocol 分发 | 拉起总线；2025-09 那个「百度网盘本地端口命令执行」就挂在这条线上 |
| 安装目录权限 | `D:\apps\BaiduNetdisk` 对 `Authenticated Users` 是 **Modify** | 任何本机用户都能替换那个被注入到 explorer 的 DLL |

实测环境：Windows 10 19045，`YunShellExtV164.dll` 8.5.2.106，签名主体 `Beijing Duyou Science and Technology Co.`（度友，百度自家，**签名是真的**）。详细取证见 [EVIDENCE.md](EVIDENCE.md)。

---

## 用法

> 需要 PowerShell 5.1 及以上。`-Remove` / `-Restore` 需要**管理员**。

```powershell
# 1) 只探测，不改任何东西
.\FuckBaiduNetdisk.ps1

# 2) 看看会删什么（不落手）
.\FuckBaiduNetdisk.ps1 -Remove -DryRun -RenameFiles -RestartExplorer

# 3) 全拆
.\FuckBaiduNetdisk.ps1 -Remove -RenameFiles -RestartExplorer

# 4) 反悔，回滚
.\FuckBaiduNetdisk.ps1 -Restore -BackupDir .\backup\20261212-211601
```

### 参数

| 参数 | 作用 |
|---|---|
| `-Scan` | 默认动作，只读 |
| `-Remove` | 执行移除（管理员） |
| `-DryRun` | 配合 `-Remove`，只打印不落手 |
| `-Restore` | 从 `-BackupDir` 里的 `.reg` + `actions.json` 回滚 |
| `-Target` | `All`（默认）\| `Overlay` 只摘覆盖图标 \| `ShellExt` 摘注入面 \| `Autostart` 只关自启 |
| `-RenameFiles` | 顺便把 shell 扩展 DLL 改名成 `.disabled`（**不删**） |
| `-RestartExplorer` | 摘完重启 explorer，让已注入的 DLL 真正卸载 |
| `-BackupDir` | 备份目录，默认 `.\backup\<时间戳>` |
| `-Needle` | 路径匹配关键字，默认 `BaiduNetdisk` |
| `-VendorName` | 名字匹配关键字，默认 `Yun` |

### 移除顺序（重要）

先删注册表键 → 再重启 explorer 让 DLL 卸载 → 最后改名。反过来的话文件被占用，改名会失败。

---

## 回滚

每次 `-Remove` 都会在 `-BackupDir` 留全套：

- 每个被删的注册表键一份 `.reg`（`reg export` 原样导出）
- `scan-before.json` 移除前的完整命中清单
- `actions.json` 实际执行过的动作

`-Restore` 会 `reg import` 全部 `.reg`，并把 `.disabled` 改回原名。

---

## 已知限制

- **升级/重装会复发**。百度网盘的 `updateagent.dll`、`kernelUpdate.exe`、`AutoUpdate\` 会把注册表写回来。脚本会把它们标成 `Updater` 但不自动处理——要不要动它们自己决定。
- 拆完之后网盘的「右键上传/分享」「同步覆盖图标」就没了。**本体照常能跑**（文件只是改名，需要时改回来）。
- 只覆盖 shell 注入面和自启。网盘自身的常驻进程（`BaiduNetdisk.exe`、`YunDetectService.exe`）不在本脚本的杀戮范围，那属于卸载范畴。
- 探测里的 CLSID 深扫要遍历整棵 `HKCR\CLSID`，**慢几十秒**，正常。

## License

[MITNC-1.0](https://github.com/the-shop/mitnc)。