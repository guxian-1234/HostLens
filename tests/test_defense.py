"""No real Defender changes, UAC dialogs, malware or external network operations."""
from http.client import HTTPConnection
import json
from pathlib import Path
import sqlite3
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from hostlens.defense import Defense
from hostlens.web import LocalServer
from hostlens import windows_defense as win

IP = "1.1.1.1"  # Metadata only. Never contacted or blocked.
NAME = win.PREFIX + "e"*32


def snapshot(ip=IP, born=100, errors=()):
    return dict(readErrors=errors, procs=[dict(pid=34,born=born)],
                conns=[dict(pid=34,local="10.1.1.1:1234",local_ip="10.1.1.1",remote_ip=ip,
                            remote=ip+":443",state="ESTABLISHED")])


class FakeDriver:
    available = True
    consent = True
    result = "scanned"
    bad_read = False

    def __init__(self):
        self.ran = []
        self.approvals = []
        self.active = {}
        self.opens = 0

    def security(self):
        self.opens += 1

    def read(self):
        if self.bad_read:
            raise OSError("personal path")
        return dict(engine=True,realtime=True,network=2,prereq=True,
                    firewall=True,active=dict(self.active),threats=[])

    def approve(self, summary):
        self.approvals.append(summary)
        return self.consent

    def execute(self, action, rule):
        self.ran.append((action,rule))
        if self.result == "installed":
            self.active[rule["name"]] = [rule["ip"],rule["direction"]]
        if self.result == "removed":
            self.active.pop(rule["name"],None)
        return self.result


class Workflow(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:",check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        self.driver = FakeDriver()
        self.guard = Defense(self.db,threading.RLock(),self.driver)
        self.addCleanup(self.join)

    def join(self):
        if self.guard.worker:
            self.guard.worker.join(timeout=3)
            self.assertFalse(self.guard.worker.is_alive())

    def plan(self, action="quick", target=""):
        return self.guard.handle(dict(op="plan",action=action,target=target))["ticket"]

    def apply(self, ticket):
        self.guard.handle(dict(op="apply",ticket=ticket))
        self.join()
        return self.guard.view()

    def observe(self, **kwargs):
        state = snapshot(**kwargs)
        self.guard.observe(state)
        return state["conns"][0].get("guardId")

    def install(self):
        self.driver.result = "installed"
        result = self.apply(self.plan("outbound",self.observe()))
        self.assertTrue(result["rules"][0]["verified"])
        return result["rules"][0]["name"]

    def test_no_implicit_operations_or_published_tokens(self):
        handle = self.observe()
        ticket = self.plan("inbound",handle)
        self.assertFalse(self.driver.ran or self.driver.approvals)
        self.assertNotIn(ticket,json.dumps(self.guard.view()))

    def test_cancel_at_native_prompt(self):
        self.driver.consent = False
        result = self.apply(self.plan("inbound",self.observe()))
        self.assertIn(IP,self.driver.approvals[0])
        self.assertIn("入站",self.driver.approvals[0])
        self.assertEqual(result["log"][0]["result"],"cancelled")
        self.assertFalse(self.driver.ran or result["rules"])

    def test_cancel_at_uac(self):
        self.driver.result = "cancelled"
        result = self.apply(self.plan("outbound",self.observe()))
        self.assertEqual(result["rules"],[])
        self.assertEqual(result["log"][0]["result"],"cancelled")

    def test_one_use_and_expiry(self):
        ticket=self.plan()
        self.apply(ticket)
        with self.assertRaises(ValueError):
            self.apply(ticket)
        with patch("hostlens.defense.time.monotonic",return_value=100):
            ticket=self.plan("full")
        with patch("hostlens.defense.time.monotonic",return_value=160):
            with self.assertRaises(ValueError):
                self.apply(ticket)
        self.assertEqual(self.driver.ran,[("quick",None)])

    def test_reject_raw_input(self):
        for data in (dict(op="apply",ticket="admin"), dict(op="security",url="test"),
                     dict(op="refresh",cmd="scan"),dict(op="run"),dict(op="plan",action="quick"),
                     dict(op="plan",action=["quick"],target="")):
            with self.assertRaises(ValueError):
                self.guard.handle(data)
        for action, target in (("remove",""),("undo",NAME),("outbound",IP),
                               ("full","C:\\Windows"),("quick",{}),("network","")):
            with self.assertRaises(ValueError):
                self.plan(action,target)
        self.assertFalse(self.driver.ran or self.driver.opens)

    def test_unavailable_system(self):
        self.driver.available=False
        self.assertIsNone(self.observe())
        for op in ("refresh","security"):
            with self.assertRaises(ValueError):
                self.guard.handle(dict(op=op))
        with self.assertRaises(ValueError):
            self.plan()

    def test_exact_loopback_has_explanation_and_no_handle(self):
        for addr in ("127.0.0.1","127.1.2.3","::1","::ffff:127.0.0.1"):
            state=snapshot(ip=addr)
            c=state["conns"][0]
            c.update(guardId="old",guardReason="old",local_ip=addr)
            self.guard.observe(state)
            self.assertEqual(c["guardReason"],"loopback")
            self.assertNotIn("guardId",c)
            self.assertFalse(self.guard.peers)

    def test_reason_changes_clear_old_handle(self):
        row=snapshot()
        self.guard.observe(row)
        c=row["conns"][0]
        self.assertIn("guardId",c)
        row.update(readErrors=["tcp"])
        self.guard.observe(row)
        self.assertEqual(c["guardReason"],"partial")
        self.assertNotIn("guardId",c)
        row.update(readErrors=[])
        c.update(state="LISTEN")
        self.guard.observe(row)
        self.assertEqual(c["guardReason"],"listen")
        c.update(state="ESTABLISHED",remote_ip="192.168.1.1")
        self.guard.observe(row)
        self.assertEqual(c["guardReason"],"nonpublic")
        c.update(remote_ip=IP)
        self.guard.observe(row)
        self.assertIn("guardId",c)
        self.assertNotIn("guardReason",c)

    def test_preview_only_resolves_recent_handles_without_tickets_or_writes(self):
        state=snapshot()
        state["at"]=123
        self.guard.observe(state)
        before=self.db.total_changes
        target=state["conns"][0]["guardId"]
        self.assertEqual(self.guard.handle(dict(op="preview",target=target)),dict(ip=IP,at=123))
        self.assertIsNone(self.guard.ticket)
        self.assertEqual(self.db.total_changes,before)
        self.assertEqual(self.guard.view()["log"],[])
        self.assertEqual(self.guard.view()["rules"],[])
        self.assertFalse(self.driver.ran or self.driver.approvals or self.driver.opens)
        self.assertIsNone(self.guard.worker)
        self.assertTrue(self.guard.view()["peersFresh"])
        self.guard.observed-=31
        self.assertFalse(self.guard.view()["peersFresh"])
        with self.assertRaises(ValueError):
            self.guard.handle(dict(op="preview",target=target))

    def test_preview_rejects_stale_unknown_and_extra_inputs(self):
        target=self.observe()
        with self.assertRaises(ValueError):
            self.guard.handle(dict(op="preview",target=target,action="inbound"))
        self.observe(born=999)
        for bad in (target,IP,"",{},None,["other"]):
            with self.assertRaises(ValueError):
                self.guard.handle(dict(op="preview",target=bad))
        self.assertFalse(self.driver.ran or self.driver.approvals)


    def test_only_stable_recent_peers(self):
        handle = self.observe()
        self.assertEqual(handle,self.observe())
        self.assertNotEqual(handle,self.observe(born=101))
        with self.assertRaises(ValueError):
            self.plan("outbound",handle)
        self.assertIsNone(self.observe(errors=["tcp"]))
        self.assertIsNone(self.observe(errors=["process"]))
        self.assertIsNone(self.observe(born=None))
        self.assertIsNone(self.observe(ip="127.0.0.1"))
        state=snapshot()
        state["procs"] *= 2
        self.guard.observe(state)
        self.assertFalse(self.guard.peers)
        state=snapshot()
        state["conns"][0]["local_ip"]=IP
        self.guard.observe(state)
        self.assertFalse(self.guard.peers)
        handle=self.observe()
        self.guard.observed-=31
        with self.assertRaises(ValueError):
            self.plan("inbound",handle)

    def test_connection_disappears_after_review(self):
        ticket=self.plan("outbound",self.observe())
        self.guard.observe({})
        with self.assertRaises(ValueError):
            self.apply(ticket)
        self.assertFalse(self.driver.ran)

    def test_recheck_after_native_consent(self):
        ticket=self.plan("outbound",self.observe())
        self.driver.approve=lambda _: self.observe(born=110) is not None
        view=self.apply(ticket)
        self.assertEqual(view["log"][0]["result"],"stale")
        self.assertFalse(self.driver.ran)

    def test_only_own_rule_can_be_undone(self):
        name=self.install()
        self.assertRegex(name,win.RULE)
        with self.assertRaises(ValueError):
            self.plan("outbound",self.observe())
        with self.assertRaises(ValueError):
            self.plan("undo","other")
        self.driver.result="changed"
        view=self.apply(self.plan("undo",name))
        self.assertEqual(view["rules"][0]["name"],name)
        self.driver.result="removed"
        view=self.apply(self.plan("undo",name))
        self.assertFalse(view["rules"])
        self.assertEqual(view["log"][0]["result"],"removed")

    def test_inconclusive_install_keeps_undo(self):
        self.driver.result="unknown"
        view=self.apply(self.plan("inbound",self.observe()))
        self.assertFalse(view["rules"][0]["verified"])
        self.driver.result="absent"
        view=self.apply(self.plan("undo",view["rules"][0]["name"]))
        self.assertFalse(view["rules"])

    def test_rule_record_survives_restart_without_retry(self):
        name=self.install()
        with self.db:
            self.db.execute("UPDATE defense_actions SET result='pending'")
        again=Defense(self.db,self.guard.lock,self.driver)
        view=again.view()
        self.assertIsNone(view["rules"][0]["verified"])
        self.assertEqual(view["rules"][0]["name"],name)
        self.assertEqual(view["log"][0]["result"],"unknown")
        self.assertEqual(len(self.driver.ran),1)

    def test_read_failure_drops_old_status(self):
        self.install()
        self.driver.bad_read=True
        self.guard.last_read=-100
        self.guard.handle({"op":"refresh"})
        self.join()
        view=self.guard.view()
        self.assertEqual(view["status"],{})
        self.assertTrue(view["error"])
        self.assertIsNone(view["rules"][0]["verified"])
        self.assertNotIn("personal path",json.dumps(view))

    def test_busy_does_not_lock_sampler(self):
        entered,release=threading.Event(),threading.Event()
        def approve(_):
            entered.set()
            return release.wait(3)
        self.driver.approve=approve
        try:
            self.guard.handle({"op":"apply","ticket":self.plan()})
            self.assertTrue(entered.wait(2))
            self.assertEqual(self.guard.view()["busy"],"quick")
            with self.assertRaises(ValueError):
                self.plan()
        finally:
            release.set()
        self.join()
        self.assertFalse(self.guard.view()["busy"])

    def test_stop_while_confirming(self):
        def closing(_):
            self.guard.closed=True
            return True
        self.driver.approve=closing
        self.apply(self.plan("full"))
        self.assertFalse(self.driver.ran)

    def test_network_requires_read_first(self):
        self.guard.handle({"op":"refresh"})
        self.join()
        self.driver.result="enabled"
        self.apply(self.plan("network"))
        self.assertEqual(self.driver.ran,[("network",None)])
        self.guard.handle({"op":"security"})
        with self.assertRaises(ValueError):
            self.guard.handle({"op":"security"})
        self.assertEqual(self.driver.opens,1)

    def test_authenticated_two_phase_api(self):
        server=LocalServer(SimpleNamespace(defense=self.guard,scanner=SimpleNamespace()))
        self.addCleanup(server.server_close)
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.02},daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        def call(data,origin=server.origin,token=server.token):
            conn=HTTPConnection("127.0.0.1",server.server_port,timeout=3)
            try:
                conn.request("POST","/api/defense",json.dumps(data),
                             {"Origin":origin,"X-HostLens":token,"Content-Type":"application/json"})
                resp=conn.getresponse()
                return resp.status,json.loads(resp.read())
            finally:
                conn.close()
        plan={"op":"plan","action":"quick","target":""}
        self.assertEqual(call(plan,origin="null")[0],403)
        self.assertEqual(call(plan,token="not-authorized")[0],403)
        self.assertEqual(call(dict(plan, command="test"))[0],400)
        preview = dict(op="preview",target=self.observe())
        self.assertEqual(call(preview,origin="null")[0],403)
        self.assertEqual(call(preview,token="bad")[0],403)
        self.assertEqual(call(preview),(200,{"ip":IP,"at":0}))
        self.assertIsNone(self.guard.ticket)
        self.assertFalse(self.driver.approvals or self.driver.ran)
        status,lease=call(plan)
        self.assertEqual(status,200)
        self.assertFalse(self.driver.ran)
        apply=dict(op="apply",ticket=lease["ticket"])
        self.assertEqual(call(apply)[0],200)
        self.join()
        self.assertEqual(call(apply)[0],400)
        self.assertEqual(self.driver.ran,[("quick",None)])


class WindowsBoundary(unittest.TestCase):
    def test_special_addresses_and_text_never_become_targets(self):
        for ip in ("127.0.0.1","10.0.0.1","192.168.1.1","100.64.1.1","::","::1","ff02::1",
                   "::ffff:8.8.8.8","169.254.1.2","2001:db8::1","224.0.0.1","192.0.2.1",
                   "8.8.8.8/0","8.8.8.8'","0.0.0.0","fe80::1%5","*",None,123,{}):
            self.assertIsNone(win.public_ip(ip),ip)
        for ip in (IP,"2606:4700:4700::1111"):
            self.assertEqual(win.public_ip(ip),ip)

    def test_action_dispatch_is_fixed(self):
        for action in ("quick","full","realtime","network"):
            text=win.script(action)
            self.assertIn("Get-MpComputerStatus",text)
            self.assertIn("exit 91",text)
            self.assertNotIn("Remove-MpThreat",text)
            self.assertNotIn("Exclusion",text)
        self.assertIn("QuickScan",win.script("quick"))
        self.assertIn("FullScan",win.script("full"))
        self.assertIn("-DisableRealtimeMonitoring $false",win.script("realtime"))
        self.assertIn("-EnableNetworkProtection Enabled",win.script("network"))
        with self.assertRaises(ValueError):
            win.script("other")
        self.assertNotIn(0,win.RESULTS)
        self.assertNotIn("Set-MpPreference",win.STATUS)
        self.assertNotIn("Start-MpScan",win.STATUS)

    def test_power_boundary_revalidates_parameters(self):
        rule=dict(name=NAME,ip=IP,direction="outbound")
        for bad in (dict(name="*"),dict(direction="Any"),dict(ip="10.0.0.1"),
                    dict(ip="8.8.8.8;"),dict(name=NAME+"x")):
            with self.assertRaises(ValueError):
                win.script("undo",dict(rule,**bad))
        with self.assertRaises(ValueError):
            win.script("inbound",rule)
        create=win.script("outbound",rule)
        remove=win.script("undo",rule)
        self.assertIn("-Protocol TCP",create)
        self.assertIn("-RemoteAddress $ip",create)
        self.assertIn("ActiveStore",create)
        self.assertNotIn("Remove-NetFirewallRule",create)
        self.assertIn("Owned $local[0]",remove)
        self.assertIn("-Name $n",remove)
        self.assertNotIn("New-NetFirewallRule",remove)

    def test_projects_minimal_status_and_no_private_paths(self):
        raw=dict(engine=True,realtime=1,network=True,firewall=True,threats=[
            dict(name="Fixture",id="1",status=3,ok=True,at=123,Resources=["private path"]),
            dict(name="Other",id="2",status="3",ok=1,at=-1)],
            active=[dict(name=NAME,ip=IP,direction="Inbound",description=win.description(IP,"inbound"))])
        data=win.sanitize(raw)
        self.assertNotIn("private path",json.dumps(data))
        self.assertEqual(data["threats"][0]["status"],3)
        self.assertEqual(data["threats"][1]["status"],0)
        self.assertIsNone(data["network"])
        self.assertIsNone(data["realtime"])
        self.assertEqual(data["active"][NAME],[IP,"inbound"])
        raw["active"][0]["description"]="different"
        self.assertFalse(win.sanitize(raw)["active"])
        with self.assertRaises(ValueError):
            win.sanitize([])

    def test_path_is_fixed_under_os(self):
        root=Path("System32")
        exe=Path(win.shell_program(root))
        self.assertEqual(exe.name,"powershell.exe")
        self.assertTrue(exe.is_relative_to(root))
        self.assertIn("-NoProfile",win.FLAGS)


    def test_native_rule_rechecks_peer_before_creation(self):
        cmd=win.script("inbound",dict(name=NAME,ip=IP,direction="inbound"))
        self.assertLess(cmd.index("Get-NetIPAddress"),cmd.index("New-NetFirewallRule"))
        self.assertLess(cmd.index("Get-NetTCPConnection"),cmd.index("New-NetFirewallRule"))
        self.assertIn("exit 93",cmd)
        self.assertIsNone(win.public_ip("64:ff9b::7f00:1"))

    def test_read_only_diagnostic_keeps_results_private(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from hostlens import protection_check
        data=dict(engine=True,realtime=True,network=2,prereq=True,firewall=True,
                  active={NAME:[IP,"inbound"]},threats=[dict(name="secret")])
        out=StringIO()
        with redirect_stdout(out):
            protection_check.show(data)
        self.assertIn("审核",out.getvalue())
        for field in ("secret",NAME,IP):
            self.assertNotIn(field,out.getvalue())

    def test_static_windows_parser_never_executes_input(self):
        from hostlens import protection_check
        with patch.object(win,"system_path",return_value=Path("os")), \
                patch.object(win.subprocess,"run") as run:
            protection_check.check_syntax()
        args,kwargs=run.call_args
        parser=args[0][-1]
        self.assertIn("::ParseInput",parser)
        for cmd in ("Invoke-Expression","Start-MpScan","New-NetFirewallRule","Set-MpPreference"):
            self.assertNotIn(cmd,parser)
        samples=json.loads(kwargs["input"])
        self.assertEqual(len(samples),8)
        self.assertEqual(samples[0],win.STATUS)

    def test_status_reads_are_noninteractive_and_bounded(self):
        raw=dict(engine=True,firewall=True,threats=[])
        with patch.object(win,"system_path",return_value=Path("os")), \
                patch.object(win.subprocess,"CREATE_NO_WINDOW",0,create=True), \
                patch.object(win.subprocess,"run",return_value=SimpleNamespace(
                    stdout=json.dumps(raw).encode())) as run:
            result=win.WindowsDriver().read()
        self.assertTrue(result["engine"])
        args,kwargs=run.call_args
        self.assertEqual(args[0][-1],win.STATUS)
        self.assertIn("-NonInteractive",args[0])
        self.assertLessEqual(kwargs["timeout"],30)
        self.assertFalse(kwargs.get("shell"))
