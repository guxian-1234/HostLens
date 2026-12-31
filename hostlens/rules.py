"""Pure, deterministic detection rules. No I/O and no automated remediation."""
from collections import Counter, defaultdict
from hashlib import sha256
from dataclasses import asdict, dataclass
from ipaddress import ip_address
import re


@dataclass(frozen=True)
class Rule:
    title: str
    level: str
    desc: str
    tip: str


RULES = {
    "WIN-01": Rule("短时连续登录失败", "medium",
                   "Security 中同一账号代号、来源和登录类型在 300 秒内出现至少 5 条 4625 记录。来源缺失时单独归入未知来源。",
                   "用事件编号、时间和登录类型核对自己的登录操作及仍在使用旧凭据的服务。连续失败不等于账户失陷。"),
    "WIN-02": Rule("新建用户账户", "medium",
                   "Security 记录了 4720 事件。以目标账户 SID 的本机代号关联后续记录。",
                   "对照本人近期操作或软件安装记录，确认账户的用途和来源。"),
    "WIN-03": Rule("管理员组新增成员", "high",
                   "4732 事件的目标为内置 Administrators 组。按新增成员 SID 的本机代号关联。",
                   "按记录编号在本机事件查看器复核成员与操作人，确认授权依据。"),
    "WIN-04": Rule("安全审计日志已清空", "high",
                   "Security 频道出现 1102 事件。此信号值得复核，不能单独证明入侵。",
                   "核对维护记录和授权操作，查看已有独立备份，记录日志覆盖范围。"),
    "COR-01": Rule("临时目录程序连接公网", "high",
                   "同一进程的可执行文件位于临时目录，且有已建立的公网 TCP 连接。连接方向未知。",
                   "核对进程路径、启动时间和远端地址。安装程序也可能联网，先核实发布者与近期安装记录。"),
    "SYS-01": Rule("hosts 文件变化", "high",
                   "系统 hosts 文件相对上次成功采集出现新增、内容修改或删除。",
                   "对照可信备份检查域名映射。开发工具、代理软件也可能修改该文件。"),
    "FIM-03": Rule("固定基准偏离", "high",
                   "已确认的文件摘要和当前内容不符，或在完整扫描中确认文件缺失。复核告警不会更新固定基准。",
                   "核对摘要和变更来源。原文件恢复后状态会自动变为一致。仅在确认新版本可信后才更新基准。"),
    "FIM-04": Rule("同内容路径变更", "low",
                   "同一监控目录的两次完整快照中，旧路径消失、新路径出现，且同一个非空摘要在两次快照中均只出现一次。",
                   "核对原位置与当前位置。移动、重命名或复制后删除都可能产生相同证据。固定基准仍绑定原路径。"),
    "FIM-05": Rule("多个文件内容变为一致", "high",
                   "同一监控目录两次完整快照之间，至少 3 种不同的原始摘要在原路径上变成相同的非空摘要。",
                   "先核对批量模板替换、同步和构建任务，再与独立备份比较。仅凭相同内容无法判断原因。"),
    "FIM-02": Rule("监控目录批量变化", "high",
                   "单个监控目录在两次快照间的可见变化数达到阈值。已由 FIM-04 配对的两条路径只计一次。",
                   "核对同步、解压或构建任务。若变化仍在持续且无法解释，请先保护离线备份。"),
    "RUN-01": Rule("登录启动项变化", "medium",
                   "Windows 当前用户或本机 Run、RunOnce 下的值名或值摘要发生变化。",
                   "确认近期是否安装或更新软件，在任务管理器和系统设置中复核启动项。"),
    "NET-01": Rule("新增非回环监听", "medium",
                   "发现新的非回环 TCP 监听地址、端口与进程实例组合。此规则不检测防火墙或实际可达性。",
                   "确认应用是否需要接受其他设备的连接，检查监听范围和本机防火墙规则。"),
    "PROC-01": Rule("临时目录程序启动", "low",
                    "进程主程序位于临时目录。本次监控首次发现该进程实例。",
                    "将路径和父进程与最近运行的安装包、更新器进行核对。"),
    "FIM-01": Rule("受监控文件变化", "low",
                   "与上次成功快照比较，发现文件新增、删除或 SHA-256 摘要变化。",
                   "对照近期编辑和同步记录，必要时与可信备份比较。摘要变化本身无法说明恶意性。"),
}


def catalog(disabled, is_windows, threshold, audit_state="ok", login_threshold=5):
    result = []
    for code, rule in RULES.items():
        state = "已停用" if code in disabled else "已启用"
        if code.startswith("WIN-") and state == "已启用":
            if audit_state == "off":
                state = "日志已关闭"
            elif audit_state not in ("ok","partial"):
                state = "采集受限"
        if (code == "RUN-01" or code.startswith("WIN-")) and not is_windows:
            state = "仅 Windows"
        details = asdict(rule)
        if code == "WIN-01":
            details["desc"] = details["desc"].replace("至少 5 条", f"至少 {login_threshold} 条")
        value = {"FIM-02":threshold,"WIN-01":login_threshold}.get(code)
        result.append(dict(code=code, **details, state=state, threshold=value))
    return result


def alert(code, obj, evidence, title=None):
    rule = RULES[code]
    return dict(rule=code, level=rule.level, title=title or rule.title,
                object=obj, evidence=evidence)


def temp_image(path):
    """Check the executable location, never the command line."""
    path = path.replace("\\", "/").lower()
    return (path.startswith(("/tmp/", "/var/tmp/", "/private/tmp/"))
            or bool(re.match(r"^[a-z]:/(?:users/[^/]+/appdata/local/temp|windows/temp|temp)/", path)))


def address(text):
    try:
        ip = ip_address(text.split("%")[0])
        return getattr(ip, "ipv4_mapped", None) or ip
    except ValueError:
        return None


def process_evidence(proc, by_pid):
    evidence = {"进程路径": proc["path"], "PID": proc["pid"], "父进程 PID": proc["ppid"]}
    if proc.get("born"):
        evidence["进程启动时间"] = proc["born"]
        parent = by_pid.get(proc["ppid"])
        if parent and parent is not proc and parent.get("born") and parent["born"] <= proc["born"]:
            evidence["父进程名称"] = parent["name"]
    return evidence


def signals(processes, connections):
    """Return current observations keyed by stable, per-session identities."""
    result = {}
    by_pid = {p["pid"]: p for p in processes}
    for proc in processes:
        if proc["temp"]:
            key = ("PROC-01", proc["pid"], proc["born"], proc["path"])
            result[key] = alert("PROC-01", proc["name"], process_evidence(proc, by_pid))
    for row in connections:
        proc = by_pid.get(row["pid"])
        if row["state"] == "LISTEN":
            ip = address(row["local_ip"])
            if ip is None or ip.is_loopback:
                continue
            program = (proc and proc["path"]) or row["name"]
            key = ("NET-01", row["local"], program, row["pid"], proc.get("born") if proc else None)
            result[key] = alert("NET-01", row["name"], {
                **(process_evidence(proc, by_pid) if proc else {"PID": row["pid"]}),
                "监听地址": row["local"], "协议": "TCP"})
        elif row["state"] == "ESTABLISHED" and proc and proc["temp"]:
            ip = address(row["remote_ip"])
            if not ip or not ip.is_global or ip.is_multicast:
                continue
            key = ("COR-01", proc["pid"], proc["born"], proc["path"], str(ip))
            result[key] = alert("COR-01", proc["name"], {
                **process_evidence(proc, by_pid), "远端地址": row["remote"], "连接状态": "ESTABLISHED"})
    return result


def stage_observations(state, valid, previous):
    """Compute new signals and a candidate baseline, applied only after DB commit."""
    errors = set(state.get("readErrors", ()))
    full = valid and not errors
    # Explicitly failed TCP still leaves an independently usable process list.
    # Unknown or process errors cannot safely drive process attribution.
    if not full and errors != {"tcp"}:
        return [], previous

    procs = state["procs"]
    conns = state["conns"] if full else []
    current = signals(procs, conns)
    observed = {"PROC-01": set()}
    if full:
        observed.update({"NET-01": set(), "COR-01": set()})
    hidden = {(p["pid"], p["born"]) for p in procs if not p["path"] and p.get("born")}
    # Preserve a known temporary image across an unreadable path. Never infer
    # an identity from a PID alone or create a new event from carried evidence.
    if hidden:
        for key in previous.get("PROC-01", ()):
            if key[1:3] in hidden:
                observed["PROC-01"].add(key)
        if full:
            connected = {(row["pid"], str(address(row["remote_ip"]))) for row in conns
                         if row["state"] == "ESTABLISHED"}
            for key in previous.get("COR-01", ()):
                if key[1:3] in hidden and (key[1], key[4]) in connected:
                    observed["COR-01"].add(key)

    events = []
    for key, event in current.items():
        rule = event["rule"]
        # When an instance has a start time, a listener remains the same
        # across changes in visibility of its image name or executable path.
        if rule == "NET-01" and key[4] and key[3] is not None:
            key = (rule, key[1], None, key[3], key[4])
        known = previous.get(rule)
        observed[rule].add(key)
        if (known is None and rule == "COR-01") or (known is not None and key not in known):
            events.append(event)
    return events, {**previous, **observed}


EMPTY_SHA = sha256(b"").hexdigest()
CONVERGENCE_THRESHOLD = 3


def _relocations(old, current):
    """One-to-one digest matches, unique across both full trees, never just the deltas."""
    before, after = Counter(old.values()), Counter(current.values())
    gone = {old[k]: k for k in old.keys() - current.keys()
            if before[old[k]] == 1 and old[k] not in (EMPTY_SHA, "")}
    return {k: gone[current[k]] for k in current.keys() - old.keys()
            if current[k] in gone and after[current[k]] == 1}


def _convergence(scope, old, current):
    """Only in-place edits count. Templates and sync are plausible benign explanations."""
    groups = defaultdict(list)
    for path in sorted(old.keys() & current.keys()):
        value = current[path]
        if old[path] != value and value not in (EMPTY_SHA, ""):
            groups[value].append(path)
    for digest, paths in groups.items():
        distinct = len({old[path] for path in paths})
        if distinct >= CONVERGENCE_THRESHOLD:
            yield alert("FIM-05", scope, {
                "变化文件数": len(paths), "原摘要种数": distinct,
                "触发阈值": CONVERGENCE_THRESHOLD, "共同摘要": digest,
                "部分路径": "、".join(paths[:5])})


def diff(kind, scope, old, current, complete, threshold, *, previous_complete=True, disabled=()):
    """Compare one scope. Partial scans may update observed items but cannot prove deletions."""
    if old is None:
        return []
    events = []
    comparable = kind == "files" and complete and previous_complete
    moved = _relocations(old, current) if comparable and "FIM-04" not in disabled else {}
    sources = set(moved.values())
    names = sorted(set(current) | (set(old) if complete else set()))
    for name in names:
        if name in sources:
            continue
        before, after = old.get(name), current.get(name)
        if before == after:
            continue
        action = "新增" if before is None else "删除" if after is None else "修改"
        obj = name.replace("\\", "/").rsplit("/", 1)[-1]
        info = {"变化类型": action, "位置": name, "上次摘要": before or "无", "本次摘要": after or "无"}
        if name in moved:
            info.update({"变化类型": "路径变更", "原位置": moved[name],
                         "上次摘要": old[moved[name]]})
            events.append(alert("FIM-04", obj, info))
            continue
        if kind == "startup":
            code, subject = "RUN-01", "登录启动项"
        elif kind == "hosts":
            code, subject = "SYS-01", "hosts 文件"
        else:
            code, subject = "FIM-01", "受监控文件"
        events.append(alert(code, obj, info, f"{subject}已{action}"))
    if kind == "files" and len(events) >= threshold:
        events.append(alert("FIM-02", scope, {
            "变化文件数": len(events), "触发阈值": threshold,
            "部分文件": "、".join(e["object"] for e in events[:5])}))
    if comparable and "FIM-05" not in disabled:
        events.extend(_convergence(scope, old, current))
    return events
