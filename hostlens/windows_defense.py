"""Narrow Windows adapter for Defender and local, single-peer TCP rules.

No user-supplied commands or executable paths. PowerShell only runs the fixed
operations below, from the OS directory with profiles and user modules excluded.
Administrator approval is requested per operation, never for the web server.
"""
import ctypes as ct
from ctypes import wintypes as wt
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

FLAGS = ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"]
PREFIX = "HostLens23-"
TRANSLATION = tuple(map(ipaddress.ip_network, ("64:ff9b::/96", "64:ff9b:1::/48")))
RULE = re.compile(r"HostLens23-[0-9a-f]{32}")
DIRECTIONS = {"inbound": "Inbound", "outbound": "Outbound"}
LABELS = {"quick": "快速扫描", "full": "全盘扫描", "realtime": "开启实时防护",
          "network": "启用网络保护阻止模式", "inbound": "阻止入站 TCP",
          "outbound": "阻止出站 TCP", "undo": "撤销阻断"}
# A child must return one of our explicit codes. Exiting 0 by itself never
# establishes a successful change, clean result or successful quarantine.
RESULTS = {80:"scanned", 81:"enabled", 82:"installed", 83:"removed",
           84:"unverified", 85:"changed", 86:"absent", 87:"prerequisite",
           88:"policy", 89:"failed", 90:"verify", 91:"inactive", 92:"module", 93:"stale"}
PRELUDE = (
    "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"
    "$env:PSModulePath=$PSHOME+'\\Modules';"
    "$WarningPreference='SilentlyContinue';"
)
STATUS = PRELUDE + r"""
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$r=@{engine=$null;realtime=$null;mode='';network=$null;prereq=$null;signature='';threats=$null;active=$null;firewall=$null}
try {
  $m=Get-MpComputerStatus
  $r.mode=[string]$m.AMRunningMode
  $r.engine=($m.AMServiceEnabled -eq $true -and $m.AntivirusEnabled -eq $true -and $r.mode -eq 'Normal')
  $r.realtime=$m.RealTimeProtectionEnabled
  $r.signature=[string]$m.AntivirusSignatureVersion
  $p=Get-MpPreference
  if($null -ne $p.EnableNetworkProtection){$r.network=[int]$p.EnableNetworkProtection}
  $r.prereq=($r.engine -and $r.realtime -and $m.BehaviorMonitorEnabled -eq $true -and [int]$p.MAPSReporting -gt 0)
} catch {}
try {
  $names=@{}
  try {foreach($t in @(Get-MpThreat)){$names[[string]$t.ThreatID]=[string]$t.ThreatName}} catch {}
  $items=@()
  foreach($t in @(Get-MpThreatDetection | Sort-Object LastThreatStatusChangeTime -Descending | Select-Object -First 25)){
    $stamp=0
    if($t.LastThreatStatusChangeTime){$stamp=([DateTimeOffset]$t.LastThreatStatusChangeTime).ToUnixTimeSeconds()}
    $items+=@{id=[string]$t.ThreatID;name=$names[[string]$t.ThreatID];status=[int]$t.ThreatStatusID;ok=$t.ActionSuccess;at=$stamp}
  }
  $r.threats=$items
} catch {}
try {
  $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
  if($profiles.Count -gt 0){$r.firewall=(@($profiles | Where-Object {$_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False'}).Count -eq 0)}
  $items=@()
  foreach($f in @(Get-NetFirewallRule -PolicyStore ActiveStore -Name 'HostLens23-*' -ErrorAction SilentlyContinue | Select-Object -First 100)){
    if($f.Action -ne 'Block' -or $f.Enabled -ne 'True' -or $f.DisplayName -ne $f.Name){continue}
    $address=@(($f | Get-NetFirewallAddressFilter).RemoteAddress)
    $port=$f | Get-NetFirewallPortFilter
    if(($port.LocalPort -join ',') -ne 'Any' -or ($port.RemotePort -join ',') -ne 'Any'){continue}
    if($address.Count -eq 1 -and [string]$port.Protocol -in @('TCP','6')){
      $items+=@{name=$f.Name;ip=[string]$address[0];direction=[string]$f.Direction;description=$f.Description}
    }
  }
  $r.active=$items
} catch {}
[Console]::WriteLine(($r | ConvertTo-Json -Depth 4 -Compress))
"""

# No changes to exclusions, cloud submission, threat defaults or audit policy.
_CHECK = (
    "Import-Module Defender -ErrorAction Stop;$m=Get-MpComputerStatus;"
    "if($m.AMServiceEnabled -ne $true -or $m.AntivirusEnabled -ne $true "
    "-or $m.AMRunningMode -ne 'Normal'){exit 91};"
)
_ACTIONS = {
    "quick": "Start-MpScan -ScanType QuickScan -ErrorAction Stop;exit 80",
    "full": "Start-MpScan -ScanType FullScan -ErrorAction Stop;exit 80",
    "realtime": (
        "if($m.RealTimeProtectionEnabled -ne $true){Set-MpPreference -DisableRealtimeMonitoring $false};"
        "if((Get-MpComputerStatus).RealTimeProtectionEnabled -eq $true){exit 81};exit 90"),
    "network": (
        "$p=Get-MpPreference;"
        "if($m.RealTimeProtectionEnabled -ne $true -or $m.BehaviorMonitorEnabled -ne $true "
        "-or [int]$p.MAPSReporting -le 0 -or $null -eq $p.EnableNetworkProtection){exit 87};"
        "if([int]$p.EnableNetworkProtection -ne 1){Set-MpPreference -EnableNetworkProtection Enabled};"
        "if([int](Get-MpPreference).EnableNetworkProtection -eq 1){exit 81};exit 90"),
}


def public_ip(value):
    """Accept one canonical public unicast address, excluding transition aliases."""
    if not isinstance(value, str) or len(value) > 45 or "%" in value:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if (not ip.is_global or ip.is_private or ip.is_loopback or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified or ip.is_link_local):
        return None
    if ip.version == 6 and (ip.ipv4_mapped or ip.teredo or ip.sixtofour or ip.is_site_local):
        return None
    if ip.version == 6 and any(ip in net for net in TRANSLATION):
        return None
    if ip.version == 4 and ip in ipaddress.ip_network('192.0.0.0/24'):
        return None
    return str(ip) if str(ip) == value else None


def description(ip, direction):
    return f"HostLens 2.3 TCP {DIRECTIONS[direction]} {ip}"


def firewall_script(action, rule):
    """Only fixed operations and revalidated typed values may cross UAC."""
    ip, name, direction = rule["ip"], rule["name"], rule["direction"]
    if (not public_ip(ip) or not isinstance(name, str) or not RULE.fullmatch(name)
            or direction not in DIRECTIONS or action not in (direction, "undo")):
        raise ValueError("防火墙规则参数无效")
    setup = (f"$n='{name}';$ip='{ip}';$way='{DIRECTIONS[direction]}';"
             f"$desc='{description(ip, direction)}';"
             "Import-Module NetSecurity -ErrorAction Stop;")
    # Enumerate by store and filter by literal name. An enumeration failure
    # must not be interpreted as an absent rule.
    helpers = (
        "function Owned($f){"
        "if($f.Name -ne $n -or $f.DisplayName -ne $n -or $f.Description -ne $desc -or "
        "$f.Action -ne 'Block' -or $f.Direction -ne $way){return $false};"
        "$a=@(($f|Get-NetFirewallAddressFilter).RemoteAddress);$p=$f|Get-NetFirewallPortFilter;"
        "if($a.Count -ne 1 -or [string]$p.Protocol -notin @('TCP','6')){return $false};"
        "if(($p.LocalPort -join ',') -ne 'Any' -or ($p.RemotePort -join ',') -ne 'Any'){return $false};"
        "return ([ipaddress]$a[0]).Equals([ipaddress]$ip)};"
        "function Rules($store){Get-NetFirewallRule -PolicyStore $store -ErrorAction Stop|"
        "Where-Object {$_.Name -eq $n}};"
        "$local=@(Rules 'PersistentStore');")
    if action == "undo":
        op = ("if($local.Count -eq 0){exit 86};"
              "if($local.Count -ne 1 -or -not (Owned $local[0])){exit 85};"
              "Remove-NetFirewallRule -PolicyStore PersistentStore -Name $n -ErrorAction Stop;"
              "if(@(Rules 'PersistentStore').Count -eq 0){exit 83};exit 84")
    else:
        op = ("if($local.Count -ne 0){exit 85};"
              "$profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore);"
              "if($profiles.Count -eq 0){exit 88};"
              "foreach($p in $profiles){if($p.Enabled -ne 'True' -or $p.AllowLocalFirewallRules -eq 'False'){exit 88}};"
              "$stage=92;Import-Module NetTCPIP -ErrorAction Stop;"
              "$self=@(Get-NetIPAddress -ErrorAction Stop | Where-Object {([ipaddress]$_.IPAddress).Equals([ipaddress]$ip)});"
              "$live=@(Get-NetTCPConnection -State Established -ErrorAction Stop | "
              "Where-Object {([ipaddress]$_.RemoteAddress).Equals([ipaddress]$ip)});"
              "if($self.Count -ne 0 -or $live.Count -eq 0){exit 93};"
              "$stage=89;$null=New-NetFirewallRule -PolicyStore PersistentStore -Name $n -DisplayName $n "
              "-Description $desc -Direction $way -RemoteAddress $ip -Protocol TCP "
              "-Profile Any -Action Block -Enabled True -ErrorAction Stop;"
              "$stage=84;$effective=@(Rules 'ActiveStore');"
              "if($effective.Count -eq 1 -and $effective[0].Enabled -eq 'True' "
              "-and (Owned $effective[0])){exit 82};exit 84")
    return setup + helpers + "$stage=89;" + op


def script(action, rule=None):
    if action in _ACTIONS and rule is None:
        operation = _CHECK + "$stage=89;" + _ACTIONS[action]
    elif action in (*DIRECTIONS, "undo") and rule is not None:
        operation = firewall_script(action, rule)
    else:
        raise ValueError("未知的防护操作")
    return PRELUDE + "$stage=92;try{" + operation + "}catch{exit $stage}"


def _flag(v):
    return v if type(v) is bool else None


def _text(v, n=80):
    return "".join(c for c in v[:n] if c.isprintable()) if isinstance(v, str) else ""


def _number(v, limit):
    return v if type(v) is int and 0 <= v <= limit else 0


def sanitize(raw):
    if not isinstance(raw, dict) or not {"engine","threats","firewall"}.issubset(raw):
        raise ValueError("系统防护数据格式异常")
    data = {k: _flag(raw.get(k)) for k in ("engine","realtime","prereq","firewall")}
    net = raw.get("network")
    data["network"] = net if type(net) is int and net in (0,1,2) else None
    data["signature"] = _text(raw.get("signature"), 40)
    data["mode"] = _text(raw.get("mode"), 36)
    data["threats"] = None
    if isinstance(raw["threats"], list):
        data["threats"] = [
            dict(id=_text(t.get("id"), 20), name=_text(t.get("name")),
                 status=_number(t.get("status"),255), ok=_flag(t.get("ok")),
                 at=_number(t.get("at"), 253402300799))
            for t in raw["threats"][:25] if isinstance(t,dict)]
    data["active"] = None
    if isinstance(raw.get("active"),list):
        data["active"] = {}
        for f in raw["active"][:100]:
            if (not isinstance(f,dict) or not isinstance(f.get("name"),str)
                    or not RULE.fullmatch(f["name"])):
                continue
            ip = _text(f.get("ip"), 60)
            try:
                ip = str(ipaddress.ip_address(ip))
            except ValueError:
                continue
            direction = _text(f.get("direction")).lower()
            if (public_ip(ip) and direction in DIRECTIONS
                    and f.get("description") == description(ip, direction)):
                data["active"][f["name"]] = [ip,direction]
    return data



def system_path():
    system = ct.create_unicode_buffer(32768)
    fn = ct.windll.kernel32.GetSystemDirectoryW
    fn.argtypes, fn.restype = [wt.LPWSTR, wt.UINT], wt.UINT
    if not 0 < fn(system, len(system)) < len(system):
        raise OSError("GetSystemDirectory")
    return Path(system.value)


def shell_program(system):
    return str(system / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def show_dialog(title, message, flags):
    # MB_DEFBUTTON2 defaults to No for every permission change.
    dialog = ct.windll.user32.MessageBoxW
    dialog.argtypes = [wt.HWND, wt.LPCWSTR, wt.LPCWSTR, wt.UINT]
    dialog.restype = ct.c_int
    return dialog(None, message, title, flags | 0x10000 | 0x40000)


class Launch(ct.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("fMask", wt.ULONG), ("hwnd", wt.HWND),
                ("lpVerb", wt.LPCWSTR), ("lpFile", wt.LPCWSTR), ("lpParameters", wt.LPCWSTR),
                ("lpDirectory", wt.LPCWSTR), ("nShow", ct.c_int), ("hInstApp", wt.HINSTANCE),
                ("lpIDList", ct.c_void_p), ("lpClass", wt.LPCWSTR), ("hkeyClass", wt.HKEY),
                ("dwHotKey", wt.DWORD), ("hIcon", wt.HANDLE), ("hProcess", wt.HANDLE)]


def authorized_change(system, action, rule):
    """No PowerShell profile, script file, encoded input or execution-policy override."""
    text = script(action, rule)
    shell = ct.WinDLL("shell32", use_last_error=True)
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    shell.ShellExecuteExW.argtypes = [ct.POINTER(Launch)]
    shell.ShellExecuteExW.restype = wt.BOOL
    kernel.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    kernel.WaitForSingleObject.restype = wt.DWORD
    kernel.GetExitCodeProcess.argtypes = [wt.HANDLE, ct.POINTER(wt.DWORD)]
    kernel.GetExitCodeProcess.restype = wt.BOOL
    kernel.CloseHandle.argtypes = [wt.HANDLE]
    kernel.CloseHandle.restype = wt.BOOL
    info = Launch(cbSize=ct.sizeof(Launch), fMask=0x40 | 0x100, lpVerb="runas",
                  lpFile=shell_program(system), lpDirectory=str(system), nShow=1,
                  lpParameters=subprocess.list2cmdline([*FLAGS, text]))
    if not shell.ShellExecuteExW(ct.byref(info)):
        return "cancelled" if ct.get_last_error() == 1223 else "unavailable"
    if not info.hProcess:
        return "unknown"
    try:
        value = wt.DWORD()
        limit = 7 * 86400000 if action in ("quick", "full") else 120000
        if kernel.WaitForSingleObject(info.hProcess, limit) != 0:
            return "unknown"
        if not kernel.GetExitCodeProcess(info.hProcess, ct.byref(value)):
            return "unknown"
        return RESULTS.get(value.value, "unknown")
    finally:
        kernel.CloseHandle(info.hProcess)


class WindowsDriver:
    available = os.name == "nt" and sys.maxsize > 2**32

    def read(self):
        system = system_path()
        result = subprocess.run([shell_program(system), *FLAGS, STATUS],
                                cwd=system, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                creationflags=subprocess.CREATE_NO_WINDOW, timeout=25, check=True)
        return sanitize(json.loads(result.stdout.decode("utf-8-sig")))

    def approve(self, summary):
        return show_dialog("HostLens · 核对本机操作", summary +
                           "\n\n仅在你本人发起操作并已核对内容时选择“是”。"
                           "\n接下来 Windows 可能要求管理员授权。", 0x04 | 0x30 | 0x100) == 6

    def execute(self, action, rule):
        return authorized_change(system_path(), action, rule)

    def security(self):
        os.startfile("windowsdefender:")
