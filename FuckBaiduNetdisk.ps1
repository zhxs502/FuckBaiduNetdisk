#Requires -Version 5.1
<#
.SYNOPSIS
    百度网盘（BaiduNetdisk）Windows 注入 / 自启 / Shell 挂载点 探测与移除工具。

.DESCRIPTION
    只做三件事：找出来、列清单、按你选的拆掉，全程可回滚。

    探测范围：
      - 覆盖图标 handler（explorer 必加载，所以 DLL 常驻注入每个 explorer 进程）
      - 右键菜单 ContextMenuHandler
      - Shell 命名空间项（双击即拉起本体的那种）
      - Run / RunOnce 自启
      - 服务、计划任务、启动文件夹
      - 当前 explorer 里已经加载的模块（活体取证）
      - 安装目录签名、ACL（Authenticated Users 可写 = 谁都能换 DLL）
      - 监听端口、更新器残留（复发源）

.PARAMETER Scan
    默认动作。只读，不改任何东西。

.PARAMETER Remove
    执行移除。需要管理员。会先备份到 -BackupDir。

.PARAMETER Restore
    从备份目录回滚（reg import + 文件改回原名）。

.PARAMETER DryRun
    配合 -Remove 使用：只打印将要做的事，不落手。

.PARAMETER Target
    All（默认）| Overlay 只摘覆盖图标 | ShellExt 覆盖图标+右键菜单+命名空间 | Autostart 只关自启

.PARAMETER RenameFiles
    连同安装目录里的 shell 扩展 DLL 改名（加 .disabled），不真删。

.PARAMETER RestartExplorer
    移除后重启 explorer，让注入的 DLL 真正卸载。

.PARAMETER BackupDir
    备份目录，默认 .\backup\<yyyyMMdd-HHmmss>

.PARAMETER Needle
    匹配关键字，默认 BaiduNetdisk。改这个可以扫别的流氓软件（比如 Yun/YunGuanjia）。

.EXAMPLE
    .\FuckBaiduNetdisk.ps1
    只探测，打印表格。

.EXAMPLE
    .\FuckBaiduNetdisk.ps1 -Remove -RenameFiles -RestartExplorer
    全拆（需管理员）。

.EXAMPLE
    .\FuckBaiduNetdisk.ps1 -Restore -BackupDir .\backup\20261212-205500
    回滚。
#>
[CmdletBinding(DefaultParameterSetName='Scan')]
param(
	[Parameter(ParameterSetName='Scan')][switch]$Scan,
	[Parameter(ParameterSetName='Remove')][switch]$Remove,
	[Parameter(ParameterSetName='Restore')][switch]$Restore,
	[switch]$DryRun,
	[ValidateSet('All','Overlay','ShellExt','Autostart')][string]$Target='All',
	[switch]$RenameFiles,
	[switch]$RestartExplorer,
	[string]$BackupDir,
	[string]$Needle='BaiduNetdisk',
	[string]$VendorName='Yun'
)

$ErrorActionPreference='Continue'
$script:VendorName=$VendorName
$script:Hits=@()
$script:Actions=@()
$script:Renamed=@()
$script:Backup=$BackupDir
if(-not $script:Backup){ $script:Backup=Join-Path (Get-Location) ('backup\'+(Get-Date -Format 'yyyyMMdd-HHmmss')) }

function Hit($kind,$path,$detail){ $script:Hits+=[pscustomobject]@{Kind=$kind;Path=$path;Detail=$detail} }
function Say($msg,$color='Gray'){ Write-Host $msg -ForegroundColor $color }
# 名字里的关键字：CLSID 被删掉后，指向它的键就解析不出路径了，只能靠名字认领
$script:VendorName='Yun'

function IsAdmin{
	([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# 注册表 provider 路径 -> reg.exe 认的路径
function ToRegPath($p){
	$p -replace '^HKLM:','HKEY_LOCAL_MACHINE' -replace '^HKCU:','HKEY_CURRENT_USER' -replace '^HKCR:','HKEY_CLASSES_ROOT' -replace '^HKU:','HKEY_USERS'
}

# Get-ChildItem 给的是 HKEY_LOCAL_MACHINE\... 形式，Remove-Item 只认 HKLM:\...
function ToPsPath($p){
	if(-not $p){ return $p }
	$p -replace '^(?i)HKEY_LOCAL_MACHINE\\','HKLM:\' -replace '^(?i)HKEY_CURRENT_USER\\','HKCU:\' -replace '^(?i)HKEY_CLASSES_ROOT\\','HKCR:\' -replace '^(?i)HKEY_USERS\\','HKU:\'
}

# CLSID -> 服务器 DLL/EXE 路径
function Resolve-ClsidDll($clsid){
	if(-not $clsid){ return $null }
	foreach($hive in 'HKLM:\SOFTWARE\Classes\CLSID','HKCU:\SOFTWARE\Classes\CLSID','HKLM:\SOFTWARE\Classes\WOW6432Node\CLSID'){
		$base=Join-Path $hive $clsid
		if(-not (Test-Path -LiteralPath $base)){ continue }
		foreach($srv in 'InprocServer32','InProcServer32','LocalServer32','LocalServer64'){
			$q=Join-Path $base $srv
			if(Test-Path -LiteralPath $q){
				$v=(Get-ItemProperty -LiteralPath $q -ErrorAction SilentlyContinue).'(default)'
				if($v){ return ([Environment]::ExpandEnvironmentVariables($v) -replace '^"|"$','') }
			}
		}
	}
	return $null
}

function Matches($s){ $s -and ($s -match [regex]::Escape($Needle)) }

# ───────────────────────── 探测 ─────────────────────────
function Find-Overlay{
	$root='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers'
	if(-not (Test-Path -LiteralPath $root)){ return }
	Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue | ForEach-Object {
		$name=$_.PSChildName
		$clsid=(Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).'(default)'
		$dll=Resolve-ClsidDll $clsid
		$lead=$name.Length-$name.TrimStart().Length
		$clsidAlive=(Test-Path -LiteralPath ("HKLM:\SOFTWARE\Classes\CLSID\$clsid")) -or (Test-Path -LiteralPath ("HKCU:\SOFTWARE\Classes\CLSID\$clsid"))
		$byName=($name -match [regex]::Escape($script:VendorName))
		# 三种认领方式：DLL 路径命中 / 名字命中 / 前导空格抢槽位 + CLSID 已经死掉（残留）
		if((Matches $dll) -or $byName -or ($lead -ge 1 -and -not $clsidAlive)){
			$tag=if($lead -ge 2){'  <-- 抢槽位'}else{''}
			if(-not $clsidAlive){ $tag+='  残留(CLSID已不存在)' }
			Hit 'OverlayIcon' $_.Name ("{0}  [clsid={1}]  lead-spaces={2}{3}" -f $name,$clsid,$lead,$tag)
		}
	}
}

function Find-ContextMenu{
	foreach($hive in 'HKLM:\SOFTWARE\Classes','HKCU:\SOFTWARE\Classes'){
		foreach($cls in '*','Directory','Directory\Background','Folder','Drive','AllFilesystemObjects','Folder\shell'){
			$p="$hive\$cls\shellex\ContextMenuHandlers"
			if(-not (Test-Path -LiteralPath $p)){ continue }
			Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue | ForEach-Object {
				$clsid=(Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).'(default)'
				$dll=Resolve-ClsidDll $clsid
				if((Matches $dll) -or $_.PSChildName -match [regex]::Escape($script:VendorName)){
					Hit 'ContextMenu' $_.Name ("{0} -> {1}" -f $_.PSChildName,$(if($dll){$dll}else{'(CLSID已失效)'}))
				}
			}
		}
	}
}

function Find-Namespace{
	$ns=@(
		'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace',
		'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace',
		'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace',
		'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace',
		'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ControlPanel\NameSpace',
		'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ControlPanel\NameSpace'
	)
	foreach($r in $ns){
		if(-not (Test-Path -LiteralPath $r)){ continue }
		Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue | ForEach-Object {
			$clsid=$_.PSChildName
			foreach($hive in 'HKCU:\SOFTWARE\Classes\CLSID','HKLM:\SOFTWARE\Classes\CLSID'){
				$base=Join-Path $hive $clsid
				if(-not (Test-Path -LiteralPath $base)){ continue }
				$cmd=(Get-ItemProperty -LiteralPath (Join-Path $base 'Shell\Open\Command') -ErrorAction SilentlyContinue).'(default)'
				$tgt=(Get-ItemProperty -LiteralPath (Join-Path $base 'Instance\InitPropertyBag') -ErrorAction SilentlyContinue).Target
				if((Matches $cmd) -or (Matches $tgt)){
					Hit 'Namespace' $_.Name ("{0}  cmd={1}  target={2}" -f $clsid,$cmd,$tgt)
				}
			}
		}
	}
}

# 有些 CLSID 注册了但没挂在任何 NameSpace 下（历史残留 / 被别的键间接引用），
# 只能整棵 CLSID 树搜一遍。慢（几十秒），但漏了它等于没拆干净。
function Find-ClsidDeep{
	$raw=& reg.exe query 'HKCR\CLSID' /s /f $Needle /t REG_SZ 2>$null
	$guids=@()
	foreach($line in $raw){
		if($line -match '^(?:HKEY_CLASSES_ROOT\\CLSID\\)(\{[0-9A-Fa-f\-]+\})'){ $guids+=$matches[1] }
	}
	$guids | Select-Object -Unique | ForEach-Object {
		$g=$_
		foreach($h in 'HKCU:\SOFTWARE\Classes\CLSID','HKLM:\SOFTWARE\Classes\CLSID','HKLM:\SOFTWARE\Classes\WOW6432Node\CLSID'){
			if(Test-Path -LiteralPath (Join-Path $h $g)){ Hit 'ClsidRef' (Join-Path $h $g) 'CLSID 服务器指向安装目录' }
		}
	}
}

function Find-Autostart{
	$runs=@(
		'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
		'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
		'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
		'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
		'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
	)
	foreach($r in $runs){
		if(-not (Test-Path -LiteralPath $r)){ continue }
		(Get-ItemProperty -LiteralPath $r -ErrorAction SilentlyContinue).PSObject.Properties |
			Where-Object { $_.Value -is [string] -and (Matches $_.Value) } |
			ForEach-Object { Hit 'Run' $r ("{0} = {1}" -f $_.Name,$_.Value) }
	}
	$startup=[Environment]::GetFolderPath('Startup')
	Get-ChildItem -LiteralPath $startup -Filter '*.lnk' -ErrorAction SilentlyContinue | ForEach-Object {
		$sh=New-Object -ComObject WScript.Shell
		$t=$sh.CreateShortcut($_.FullName).TargetPath
		if(Matches $t){ Hit 'StartupFolder' $_.FullName $t }
	}
	Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
		Where-Object { (Matches $_.PathName) -and $_.StartMode -ne 'Disabled' } |
		ForEach-Object { Hit 'Service' $_.Name ("{0} [{1}/{2}] {3}" -f $_.Name,$_.State,$_.StartMode,$_.PathName) }
	Get-ScheduledTask -ErrorAction SilentlyContinue |
		Where-Object { (Matches ($_.Actions.Execute -join ';')) -or (Matches ($_.Actions.Arguments -join ';')) } |
		ForEach-Object { Hit 'ScheduledTask' ($_.TaskPath+$_.TaskName) $_.State }
}

function Find-LiveModules{
	Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
		$proc=$_
		try{
			$m=$proc.Modules | Where-Object { Matches $_.FileName }
			if($m){ Hit 'InjectedModule' ("pid {0} {1}" -f $proc.Id,$proc.ProcessName) (($m | ForEach-Object { Split-Path $_.FileName -Leaf }) -join ', ') }
		}catch{}
	}
}

function Find-Files{
	$dirs=@()
	Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
		if(Matches $_.ExecutablePath){ $dirs+=(Split-Path $_.ExecutablePath -Parent) }
	}
	foreach($r in 'C:\Program Files\BaiduNetdisk','C:\Program Files (x86)\BaiduNetdisk'){
		if(Test-Path -LiteralPath $r){ $dirs+=$r }
	}
	# 从已命中的 CLSID 反推安装目录，避免硬编码
	foreach($hit in ($script:Hits | Where-Object { $_.Kind -in 'OverlayIcon','ContextMenu','Namespace','ClsidRef' })){
		if($hit.Detail -match '([A-Za-z]:\\[^"]*?\.(dll|exe))'){ $dirs+=(Split-Path $matches[1] -Parent) }
	}
	$dirs=$dirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
	foreach($d in $dirs){
		Hit 'InstallDir' $d ('files=' + (Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue).Count)
		# Authenticated Users 可写 = 任何本机用户都能替换 shell 扩展 DLL
		$acl=Get-Acl -LiteralPath $d -ErrorAction SilentlyContinue
		$w=$acl.Access | Where-Object { $_.IdentityReference -match 'Authenticated Users|Users$' -and ($_.FileSystemRights -match 'Modify|FullControl|Write') }
		if($w){ Hit 'WeakAcl' $d ('可写主体: ' + (($w | ForEach-Object { $_.IdentityReference }) -join ', ') + '  <-- 可被替换成任意 DLL') }
		# 签名
		Get-ChildItem -LiteralPath $d -Filter '*ShellExt*' -ErrorAction SilentlyContinue | ForEach-Object {
			$s=Get-AuthenticodeSignature -LiteralPath $_.FullName -ErrorAction SilentlyContinue
			Hit 'Signed' $_.FullName ("{0} | {1}" -f $s.Status,($s.SignerCertificate.Subject -replace '.*?CN=([^,]+).*','$1'))
		}
		# 更新器 = 复发源
		Get-ChildItem -LiteralPath $d -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'update|Upgrade' } |
			ForEach-Object { Hit 'Updater' $_.FullName '删完会被它写回来，注意' }
	}
}

function Find-Network{
	Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
		$pr=Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
		if($pr -and (Matches ($pr.Path))){
			Hit 'Listener' ("{0}:{1}" -f $_.LocalAddress,$_.LocalPort) $pr.ProcessName
		}
	}
}

function Invoke-Scan{
	$script:Hits=@()
	Find-Overlay; Find-ContextMenu; Find-Namespace; Find-ClsidDeep; Find-Autostart; Find-LiveModules; Find-Files; Find-Network
	if($script:Hits.Count -eq 0){ Say "没找到带 '$Needle' 的挂载点。" 'Green'; return }
	Say ("`n=== 命中 {0} 项 ===" -f $script:Hits.Count) 'Cyan'
	$script:Hits | Sort-Object Kind | Format-Table -Property Kind,Path,Detail -AutoSize -Wrap | Out-String -Width 240 | Write-Host
}

# ───────────────────────── 移 除 ─────────────────────────
function Backup-Key($path){
	New-Item -ItemType Directory -Force -Path $script:Backup | Out-Null
	$reg=ToRegPath $path
	$file=Join-Path $script:Backup (($reg -replace '[\\:*?"<>|]','_')+'.reg')
	if(-not (Test-Path -LiteralPath $file)){
		& reg.exe export $reg $file /y | Out-Null
	}
}

function Do-Action($verb,$path){
	$script:Actions+=[pscustomobject]@{Verb=$verb;Path=$path}
	if($DryRun){ Say ("  [dry-run] {0}  {1}" -f $verb,$path) 'DarkYellow'; return }
	Say ("  {0}  {1}" -f $verb,$path) 'Yellow'
}

function Remove-KeySafe($path){
	$path=ToPsPath $path
	Do-Action 'DELKEY' $path
	if($DryRun){ return }
	Backup-Key $path
	if(Test-Path -LiteralPath $path){ Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue }
	if(Test-Path -LiteralPath $path){ Say ("  !! 删除失败（权限或路径）: {0}" -f $path) 'Red' }
}

function Invoke-Remove{
	if(-not (IsAdmin) -and -not $DryRun){ Say '需要管理员权限，请用管理员 PowerShell 重跑 -Remove（或加 -DryRun 只看清单）。' 'Red'; return }
	Invoke-Scan
	$kinds=switch($Target){
		'Overlay'  { @('OverlayIcon') }
		'ShellExt' { @('OverlayIcon','ContextMenu','Namespace','ClsidRef') }
		'Autostart'{ @('Run','StartupFolder','Service','ScheduledTask') }
		default    { @('OverlayIcon','ContextMenu','Namespace','ClsidRef','Run','StartupFolder','Service','ScheduledTask') }
	}
	New-Item -ItemType Directory -Force -Path $script:Backup | Out-Null
	$script:Hits | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $script:Backup 'scan-before.json') -Encoding utf8

	Say "`n=== 开始移除 (target=$Target) 备份目录: $script:Backup ===" 'Cyan'
	foreach($hit in ($script:Hits | Where-Object { $_.Kind -in $kinds })){
		if($hit.Kind -in 'OverlayIcon','ContextMenu','Namespace','ClsidRef'){ Remove-KeySafe $hit.Path }
		elseif($hit.Kind -eq 'Run'){
			$name=($hit.Detail -split ' = ')[0]
			Do-Action 'DELVALUE' ($hit.Path+' :: '+$name)
			if(-not $DryRun){ Backup-Key $hit.Path; Remove-ItemProperty -LiteralPath $hit.Path -Name $name -Force -ErrorAction SilentlyContinue }
		}
		elseif($hit.Kind -eq 'Service'){
			$svc=($hit.Detail -split ' ')[0]
			Do-Action 'SVC-DISABLE' $svc
			if(-not $DryRun){ Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue; Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue }
		}
		elseif($hit.Kind -eq 'ScheduledTask'){
			Do-Action 'TASK-DISABLE' $hit.Path
			if(-not $DryRun){ Disable-ScheduledTask -TaskPath (Split-Path $hit.Path -Parent) -TaskName (Split-Path $hit.Path -Leaf) -ErrorAction SilentlyContinue | Out-Null }
		}
	}

	if($script:Actions.Count -eq 0){ Say '没有可移除的项。' 'Yellow' }

	# 顺序讲究：先摘键 → 重启 explorer 让 DLL 卸载 → 再改名，否则文件被占用改不动
	if($RestartExplorer -and -not $DryRun){
		Say "`n=== 重启 explorer ===" 'Cyan'
		Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
		Start-Sleep -Seconds 2
		if(-not (Get-Process explorer -ErrorAction SilentlyContinue)){ Start-Process explorer.exe }
		Start-Sleep -Seconds 3
		$left=Get-Process explorer -ErrorAction SilentlyContinue | ForEach-Object {
			try{ $_.Modules | Where-Object { Matches $_.FileName } }catch{}
		}
		if($left){ Say ('  仍有注入: '+(($left | ForEach-Object { $_.FileName } | Select-Object -Unique) -join ', ')) 'Red' }
		else{ Say '  explorer 里已经没有命中模块了。' 'Green' }
	}

	if($RenameFiles){
		Say "`n=== 文件改名（不删，加 .disabled） ===" 'Cyan'
		$failed=Invoke-Rename
		if($failed){ Say '  被占用，等 3 秒重试一轮...' 'DarkYellow'; Start-Sleep -Seconds 3; $failed=Invoke-Rename }
		if($failed){ Say ('  仍失败: '+($failed -join '; ')) 'Red' }
	}

	$script:Actions | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $script:Backup 'actions.json') -Encoding utf8
	Say "`n备份/清单在: $script:Backup" 'Cyan'
	Say "回滚: .\FuckBaiduNetdisk.ps1 -Restore -BackupDir `"$script:Backup`"" 'DarkGray'
}

# 改名而不是删：文件还在，改回来就恢复。返回改不动的列表（被占用）
function Invoke-Rename{
	$names=@('YunShellExtV164.dll','YunShellExtV1.dll','YunShellExt.dll','YunShellCommand64.dll','YunShellCommand.dll','YunShellThumnail64.dll','YunShellThumnail.dll')
	$dirs=($script:Hits | Where-Object { $_.Kind -eq 'InstallDir' }).Path
	$failed=@()
	foreach($d in $dirs){
		foreach($n in $names){
			foreach($sub in '','sysres'){
				$f=Join-Path (Join-Path $d $sub) $n
				if(-not (Test-Path -LiteralPath $f)){ continue }
				if($script:Renamed -contains $f){ continue }
				if($DryRun){ Do-Action 'RENAME' ($f+' -> '+$f+'.disabled'); continue }
				try{
					Move-Item -LiteralPath $f -Destination ($f+'.disabled') -Force -ErrorAction Stop
					$script:Renamed+=$f
					Do-Action 'RENAME' ($f+' -> '+$f+'.disabled')
				}catch{ $failed+=$f }
			}
		}
	}
	return $failed
}

function Invoke-Restore{
	if(-not $script:Backup -or -not (Test-Path -LiteralPath $script:Backup)){ Say '找不到备份目录，请用 -BackupDir 指定。' 'Red'; return }
	if(-not (IsAdmin)){ Say '需要管理员权限。' 'Red'; return }
	Get-ChildItem -LiteralPath $script:Backup -Filter '*.reg' | Sort-Object Name | ForEach-Object {
		Say ("  import {0}" -f $_.Name) 'Yellow'
		& reg.exe import $_.FullName | Out-Null
	}
	Get-ChildItem -LiteralPath $script:Backup -Filter 'actions.json' -ErrorAction SilentlyContinue | ForEach-Object {
		(Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json) | Where-Object { $_.Verb -eq 'RENAME' } | ForEach-Object {
			$from, $to = $_.Path -split ' -> '
			$from=$from.Trim(); $to=$to.Trim()
			if((Test-Path -LiteralPath $to) -and -not (Test-Path -LiteralPath $from)){
				Say ("  rename back {0}" -f (Split-Path $to -Leaf)) 'Yellow'
				Move-Item -LiteralPath $to -Destination $from -Force -ErrorAction SilentlyContinue
			}
		}
	}
	Say '回滚完成，建议重启 explorer。' 'Green'
}

# ───────────────────────── 入口 ─────────────────────────
if($Restore){ Invoke-Restore }
elseif($Remove){ Invoke-Remove }
else{ Invoke-Scan }