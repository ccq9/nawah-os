"""TST-M5-LAB-TOOL (host): the lab's monitor driver (tools/project.py run_qemu_monitored,
WP-27/WP-33) against a fake QEMU — a process that writes serial markers over time and serves
a monitor socket the way QEMU does: every step's commands must be sent once its marker has
appeared, in order, and a later step must not fire on an earlier marker; a single-step
`{after, commands}` case still works; `${SCREEN}` names the run's screendump and
`${SCREEN:tag}` (WP-37) one of several, `screen-<tag>.ppm` beside it, in commands and in
host-check arguments alike. `key-down`/`key-up` (WP-38) go through QMP on one connection kept
for the run: a key pressed in one step is released by a later step, within a bounded delay of
that step's marker. `cmd_boot` itself (WP-45) on the same fake QEMU: a case that ends by the
lab's `quit` fails when the guest ended first, in a single run and in a later phase; each
phase's console failures are kept, not overwritten by the next phase; a phase's own
`timeout_s` bounds that phase. A forbidden marker of the case or of a phase fails it when it
appears in the guest's received console transcript (console.log) as in the serial log, and
the received transcript of the real ConsoleSession holds the guest's bytes, never the lab's
own `>>> ` lines (WP-82). Every monitor line of a case and of each of its phases is on the
lab's allow-list (WP-188), matched whole, before any boot: a verb outside it, a control
character or a screendump that names any path but `${SCREEN}` / `${SCREEN:<tag>}` is a lab
error with no QEMU start, and every committed case of platform/pc-qemu/target.json complies."""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
import project  # noqa: E402

FAKE_QEMU = r'''
import json, os, socket, sys, time, threading
serial, mon, record, script = sys.argv[1], sys.argv[2], sys.argv[3], json.loads(sys.argv[4])
qmp_path = sys.argv[5] if len(sys.argv) > 5 else None
got = []
qmp_got = []
marks = {}
t0 = time.monotonic()
def serve_qmp():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(qmp_path); s.listen(4)
    while True:
        c, _ = s.accept()
        c.sendall(b'{"QMP": {"version": {}, "capabilities": []}}\n')
        buf = b""
        while True:
            try:
                d = c.recv(4096)
            except OSError:
                break
            if not d:
                break
            buf += d
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                msg = json.loads(line)
                qmp_got.append([round(time.monotonic() - t0, 3), msg])
                c.sendall(b'{"event": "NOISE"}\n{"return": {}}\n')
                with open(record + ".qmp", "w") as f:
                    json.dump({"qmp": qmp_got, "marks": marks}, f)
        c.close()
if qmp_path:
    threading.Thread(target=serve_qmp, daemon=True).start()
def serve():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(mon); s.listen(4)
    while True:
        c, _ = s.accept()
        c.sendall(b"QEMU 0.0 monitor\n(qemu) ")
        buf = b""
        c.settimeout(3)
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                buf += d
        except OSError:
            pass
        got.extend(l for l in buf.decode().split("\n") if l)
        with open(record, "w") as f:
            json.dump(got, f)
        c.close()
        if "quit" in got:
            os._exit(0)  # QEMU's monitor `quit` ends the emulator with status 0
threading.Thread(target=serve, daemon=True).start()
with open(serial, "ab") as f:
    for line, wait in script:
        time.sleep(wait)
        if line.startswith("__signal_once__") and not os.path.exists(record + ".died"):
            open(record + ".died", "w").close()
            os.kill(os.getpid(), int(line[15:]))  # the emulator itself dies (QEMU's SIGSEGV), once
        if line.startswith("__signal_once__"):
            continue
        if line.startswith("__exit__"):
            os._exit(int(line[8:]))  # the guest ends by itself (a reset under -no-reboot is status 0)
        f.write((line + "\n").encode()); f.flush()
        marks[line] = round(time.monotonic() - t0, 3)
time.sleep(1.5)
if qmp_path:
    with open(record + ".qmp", "w") as f:
        json.dump({"qmp": qmp_got, "marks": marks}, f)
sys.exit(33)
'''


class MonitorSteps(unittest.TestCase):
    def drive(self, actions, script, timeout=20, sent=None):
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            serial, mon, record = d / "serial.log", d / "mon.sock", d / "record.json"
            fake = d / "fake_qemu.py"
            fake.write_text(FAKE_QEMU)
            cmd = [sys.executable, "-I", str(fake), str(serial), str(mon), str(record), json.dumps(script),
                   str(project.qmp_socket_path(mon))]
            rc = project.run_qemu_monitored(cmd, d, d / "out.log", d / "err.log", timeout, serial, mon, actions, sent=sent)
            got = json.loads(record.read_text()) if record.exists() else []
            qmp_record = pathlib.Path(str(record) + ".qmp")
            self.qmp = json.loads(qmp_record.read_text()) if qmp_record.exists() else {"qmp": [], "marks": {}}
            return rc, got, (d / "out.log").read_text(), (d / "err.log").read_text()

    def test_single_step(self):
        rc, got, out, err = self.drive({"after": "|ready=1", "commands": ["sendkey a", "screendump ${SCREEN}",
                                                                          "screendump ${SCREEN:login}"]},
                                       [("boot", 0.1), ("OSX|x|ktest|t|ready=1", 0.3)])
        self.assertEqual(rc, 33)
        self.assertEqual(got[0], "sendkey a")
        self.assertTrue(got[1].startswith("screendump ") and got[1].endswith("/screen.ppm"), got)
        # A tagged screendump lands beside the run's own, under its tag.
        self.assertTrue(got[2].endswith("/screen-login.ppm"), got)
        self.assertEqual(pathlib.Path(got[1].split(" ", 1)[1]).parent, pathlib.Path(got[2].split(" ", 1)[1]).parent)
        self.assertIn("sent 3 command(s)", out)
        self.assertEqual(err.strip(), "")

    def test_steps_in_order(self):
        actions = {"steps": [{"after": "|phase=1|", "commands": ["sendkey a", "sendkey shift-b"]},
                             {"after": "|phase=2|", "commands": ["sendkey a"]}]}
        # phase=2 appears only after phase=1; the second step must wait for it.
        rc, got, out, _ = self.drive(actions, [("OSX|x|ktest|t|phase=1|ready=1", 0.2),
                                               ("OSX|x|ktest|t|phase=2|ready=1", 1.0)])
        self.assertEqual(rc, 33)
        self.assertEqual(got, ["sendkey a", "sendkey shift-b", "sendkey a"])
        self.assertEqual(out.count("# monitor: sent"), 2)

    def test_later_step_needs_its_own_marker(self):
        actions = {"steps": [{"after": "|phase=1|", "commands": ["sendkey a"]},
                             {"after": "|phase=2|", "commands": ["sendkey b"]}]}
        rc, got, out, _ = self.drive(actions, [("OSX|x|ktest|t|phase=1|ready=1", 0.2)])
        self.assertEqual(rc, 33)
        self.assertEqual(got, ["sendkey a"])
        self.assertEqual(out.count("# monitor: sent"), 1)

    def test_serial_substitution(self):
        text = "OSX|x|ktest|screen|rect=61,85,320,200|hash=0123456789abcdef|ready=1\nnext line\n"
        self.assertEqual(project.serial_value(text, "hash="), "0123456789abcdef")
        self.assertEqual(project.serial_value(text, "rect="), "61,85,320,200")
        self.assertEqual(project.serial_value(text, "absent="), "")
        arg = project.substitute_host_arg("${SERIAL:rect=},${SERIAL:hash=}", "/d", "bid", "/s.ppm", text)
        self.assertEqual(arg, "61,85,320,200,0123456789abcdef")
        self.assertEqual(project.substitute_host_arg("${SCREEN}", "/d", "bid", "/s.ppm", text), "/s.ppm")
        self.assertEqual(project.substitute_host_arg("${SCREEN:locked}", "/d", "bid", "/ev/1/screen.ppm", text),
                         "/ev/1/screen-locked.ppm")
        self.assertEqual(project.substitute_host_arg("a=${SCREEN:x-1},b=${SCREEN}", "/d", "b", "/e/screen.ppm", text),
                         "a=/e/screen-x-1.ppm,b=/e/screen.ppm")
        two = "OSX|x|dialog|window=21,45,260,242|a=1\nOSX|x|dialog|window=21,45,520,484|a=2\n"
        self.assertEqual(project.substitute_host_arg("${SERIAL_FIRST:window=} ${SERIAL:window=}", "/d", "b", "/s", two),
                         "21,45,260,242 21,45,520,484")
        self.assertEqual(project.substitute_host_arg("${EVIDENCE}/x", "/d", "b", "/s", two, "/ev/1"), "/ev/1/x")

    def test_key_held_across_steps_through_qmp(self):
        # WP-38 (M103): Enter goes down with the unlock and comes up only once the session's
        # answer is in the serial log, within RELEASE_WAIT of it, whatever auth's PBKDF2 took.
        # The answer was printed once before (the first login): `since_previous` waits for the
        # next one, after the press.
        actions = {"steps": [{"after": "|phase=1|", "commands": ["sendkey a", "key-down ret"], "gap_s": 0.1},
                             {"after": "|answer|", "since_previous": True, "commands": ["key-up ret"]},
                             {"after": "|phase=3|", "commands": ["sendkey f"]}]}
        rc, got, out, err = self.drive(actions, [("OSX|x|session|answer|", 0.1),
                                                 ("OSX|x|ktest|t|phase=1|ready=1", 0.2),
                                                 ("OSX|x|session|answer|", 1.5),
                                                 ("OSX|x|ktest|t|phase=3|ready=1", 0.5)])
        self.assertEqual(rc, 33)
        self.assertEqual(err.strip(), "")
        self.assertEqual(got, ["sendkey a", "sendkey f"])
        msgs = [m for _, m in self.qmp["qmp"]]
        down = {"execute": "input-send-event", "arguments": {"events": [
            {"type": "key", "data": {"down": True, "key": {"type": "qcode", "data": "ret"}}}]}}
        up = {"execute": "input-send-event", "arguments": {"events": [
            {"type": "key", "data": {"down": False, "key": {"type": "qcode", "data": "ret"}}}]}}
        # One connection for the run: the handshake once, then the press and the release.
        self.assertEqual(msgs, [{"execute": "qmp_capabilities"}, down, up])
        t_down, t_up = self.qmp["qmp"][1][0], self.qmp["qmp"][2][0]
        t_answer = self.qmp["marks"]["OSX|x|session|answer|"]
        self.assertLess(t_down, t_answer, "the key goes down before the answer")
        self.assertGreaterEqual(t_up, t_answer, "the key comes up only after the answer")
        self.assertLess(t_up - t_answer, 0.5, "the release follows its marker well inside RELEASE_WAIT (1 s)")
        self.assertEqual(out.count("# monitor: sent"), 3)

    def test_since_previous_ignores_an_earlier_marker(self):
        actions = {"steps": [{"after": "|phase=1|", "commands": ["sendkey a"]},
                             {"after": "|answer|", "since_previous": True, "commands": ["sendkey b"]}]}
        rc, got, out, _ = self.drive(actions, [("OSX|x|session|answer|", 0.1), ("OSX|x|ktest|t|phase=1|ready=1", 0.2)])
        self.assertEqual(rc, 33)
        self.assertEqual(got, ["sendkey a"], "an answer printed before the previous step must not fire the next")
        self.assertEqual(out.count("# monitor: sent"), 1)

    def test_qmp_without_server_is_reported(self):
        # No QMP socket: the step's failure is logged, the run goes on to its end.
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            serial, mon, record = d / "serial.log", d / "mon.sock", d / "record.json"
            fake = d / "fake_qemu.py"
            fake.write_text(FAKE_QEMU)
            cmd = [sys.executable, "-I", str(fake), str(serial), str(mon), str(record),
                   json.dumps([("OSX|x|ktest|t|phase=1|ready=1", 0.2)])]
            rc = project.run_qemu_monitored(cmd, d, d / "out.log", d / "err.log", 20, serial, mon,
                                            {"after": "|phase=1|", "commands": ["key-down ret"]})
            self.assertEqual(rc, 33)
            self.assertIn("monitor:", (d / "err.log").read_text())

    def test_qmp_link_recovers_after_a_failed_connect(self):
        # Review 2026-11-08: a failed connect or handshake left the socket set and unusable,
        # so every later key command of the run failed too. The link reconnects instead.
        import socket, threading
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "q.sock"
            link = project.QmpLink(path)
            with self.assertRaises(OSError):
                link.key("key-down ret")          # nothing listens yet
            self.assertIsNone(link.sock)
            got = []
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(path)); srv.listen(1)
            def serve():
                c, _ = srv.accept()
                c.sendall(b'{"QMP": {}}\n')
                buf = b""
                while len(got) < 2:
                    d = c.recv(4096)
                    if not d:
                        break
                    buf += d
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        got.append(json.loads(line)["execute"])
                        c.sendall(b'{"return": {}}\n')
                c.close()
            th = threading.Thread(target=serve, daemon=True); th.start()
            link.key("key-up ret")
            th.join(5); link.close(); srv.close()
            self.assertEqual(got, ["qmp_capabilities", "input-send-event"])

    def test_ends_by_monitor_quit(self):
        # WP-45 (PLAN-ANSWER §2.5 D2-Q2): an interactive case ends by the lab's `quit` (status 0,
        # also QEMU's status for a guest reset under -no-reboot): it passes only if every step
        # was sent and the last one ends with `quit`.
        actions = {"steps": [{"after": "|phase=1|", "commands": ["sendkey a"]},
                             {"after": "|phase=2|", "commands": ["screendump ${SCREEN:end}", "quit"]}]}
        sent = []
        rc, got, out, _ = self.drive(actions, [("OSX|x|k|phase=1|", 0.2), ("OSX|x|k|phase=2|", 0.8), ("tail", 5.0)],
                                     sent=sent)
        self.assertEqual(rc, 0)
        self.assertEqual(sent, [0, 1])
        self.assertEqual(got[0], "sendkey a")
        self.assertEqual(got[-1], "quit")
        self.assertEqual(project.ends_by_failures("monitor", actions, sent), [])
        # A reset before the last step (status 0 too) is not an end by the lab.
        self.assertTrue(project.ends_by_failures("monitor", actions, [0]))
        # The last command must be `quit`; a case without steps cannot end by the monitor.
        self.assertTrue(project.ends_by_failures("monitor", {"after": "|x|", "commands": ["sendkey a"]}, [0]))
        self.assertTrue(project.ends_by_failures("monitor", None, []))
        self.assertTrue(project.ends_by_failures("reset", actions, [0, 1]))
        self.assertEqual(project.ends_by_failures(None, actions, []), [])

    def test_timeout_kills_qemu(self):
        rc, got, _, err = self.drive({"after": "|never|", "commands": ["sendkey a"]}, [("boot", 5.0)], timeout=2)
        self.assertEqual(rc, 124)
        self.assertEqual(got, [])
        self.assertIn("TIMEOUT", err)



class FakeConsole:
    """The COM2 session of a phase, reduced to its verdict: `fail` in the spec is what
    `finish()` reports and `received` what the guest sent on the console (WP-82), which
    `finish()` writes to its transcript path as the real session does."""

    def __init__(self, spec, transcript_path, serial_path, timeout):
        self.spec, self.transcript_path = spec, transcript_path
        # `attempts` (a list) gives each new session of the phase its own (received, fail).
        self.attempt = spec["attempts"].pop(0) if spec.get("attempts") else (spec.get("received", ""), spec.get("fail", []))
        self.received = self.attempt[0].encode()

    def start(self):
        pass

    def finish(self):
        self.transcript_path.write_bytes(self.received)
        return list(self.attempt[1])


class CmdBoot(unittest.TestCase):
    """cmd_boot end to end on the fake QEMU: the target, the image preparation and the records
    are stubbed; the phase loop, the monitor driver, ends_by and the verdict are the real ones.
    A phase's fake-QEMU script travels in its qemu_extra."""

    QUIT = {"steps": [{"after": "|phase=1|", "commands": ["sendkey a"], "gap_s": 0.1},
                      {"after": "|phase=2|", "commands": ["quit"], "gap_s": 0.1}]}
    GOOD = [("OSX|x|k|phase=1|", 0.2), ("OSX|x|k|phase=2|", 0.6), ("tail", 5.0)]
    RESET = [("OSX|x|k|phase=1|", 0.2), ("__exit__0", 1.0)]   # status 0 before the last step

    def boot(self, case, files=None, disks=None):
        """The verdict of `case`; `files`, when given, receives the run directory's files
        ({name: bytes}) before the directory goes; `disks`, when a list, receives the keyword
        arguments of every prepare_disk call (WP-84: `fresh`, `files`)."""
        case = dict({"id": "T", "test_id": "T", "oracle": "o", "required_markers": [], "timeout_s": 20}, **case)
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td).resolve()
            out = root / "build" / "fake"
            out.mkdir(parents=True)
            (out / "build-id.txt").write_text("bid")
            (out / "K.EFI").write_bytes(b"k")
            fake = root / "fake_qemu.py"
            fake.write_text(FAKE_QEMU)
            run_dir = root / "run"
            run_dir.mkdir()
            t = {"build": {"artifact": "${OUT}/K.EFI", "inputs": []}, "qemu": {"boot_timeout_s": 20},
                 "boot_oracle": {"test_id": "B"}}
            verdicts = []

            def qemu_cmd(t_, name, esp, serial, extra=(), disk=None, smp=None, monitor=None, console_port=None):
                mon = monitor or (root / "unused.sock")
                return [sys.executable, "-I", str(fake), str(serial), str(mon), str(root / f"rec-{serial.stem}.json"),
                        extra[0], str(project.qmp_socket_path(mon))]

            env = {k: v for k, v in project.os.environ.items() if k != "NAWAH_QEMU_TIMEOUT_S"}
            with mock.patch.dict(project.os.environ, env, clear=True), \
                    mock.patch.multiple(project, ROOT=root, load_target=lambda n: t, begin_run=lambda: None,
                                        prepare_esp=lambda *a: root, prepare_disk=lambda *a, **k: (disks is not None and disks.append(k), root / "disk.img")[1],
                                        qemu_cmd=qemu_cmd, new_run_dir=lambda slug: ("rid", run_dir),
                                        write_run=lambda *a, **k: None, digests_for=lambda *a: {},
                                        keep_artifact=lambda *a: "k", attach_evidence=lambda *a: None,
                                        ConsoleSession=FakeConsole,
                                        write_verdict=lambda d, rid, tid, v, *a, reason=None, **k: verdicts.append((v, reason))):
                project.cmd_boot("fake", suite_case=case)
            if files is not None:
                files.update({f.name: f.read_bytes() for f in run_dir.iterdir() if f.is_file()})
            self.assertEqual(len(verdicts), 1)
            return verdicts[0]

    def script(self, lines):
        return [json.dumps(lines)]

    def test_ends_by_monitor_in_one_run(self):
        case = {"expected_exit_code": 0, "ends_by": "monitor", "monitor": self.QUIT}
        self.assertEqual(self.boot(dict(case, qemu_extra=self.script(self.GOOD)))[0], "PASS")
        verdict, reason = self.boot(dict(case, qemu_extra=self.script(self.RESET)))
        self.assertEqual(verdict, "FAIL")
        self.assertIn("the run ended before the lab", reason)

    def test_ends_by_monitor_in_a_later_phase(self):
        case = {"expected_exit_code": 0, "ends_by": "monitor", "monitor": self.QUIT}
        good = {"qemu_extra": self.script(self.GOOD)}
        self.assertEqual(self.boot(dict(case, phases=[good, dict(good)]))[0], "PASS")
        verdict, reason = self.boot(dict(case, phases=[good, {"qemu_extra": self.script(self.RESET)}]))
        self.assertEqual(verdict, "FAIL")
        self.assertIn("phase 2", reason)
        self.assertIn("the run ended before the lab", reason)

    def test_console_failures_of_every_phase_are_kept(self):
        good = {"qemu_extra": self.script(self.GOOD)}
        case = {"expected_exit_code": 0, "ends_by": "monitor", "monitor": self.QUIT,
                "phases": [dict(good, console={"port": 1, "fail": ["console: svc listed 7 services"]}),
                           dict(good, console={"port": 2})]}
        verdict, reason = self.boot(case)
        self.assertEqual(verdict, "FAIL")
        self.assertIn("phase 1: console: svc listed 7 services", reason)

    def test_forbidden_marker_in_the_received_console_transcript_fails(self):
        # WP-82: the case's forbidden markers are checked on what the guest sent on the
        # console (console.log) as on the serial log; absent there, the case passes.
        good = {"qemu_extra": self.script(self.GOOD)}
        case = {"expected_exit_code": 0, "ends_by": "monitor", "monitor": self.QUIT,
                "forbidden_markers": ["lab-user-1"]}
        clean = dict(case, phases=[dict(good, console={"port": 1, "received": "nawah> svc\nauth ready\n"})])
        self.assertEqual(self.boot(clean)[0], "PASS")
        leak = dict(case, phases=[dict(good, console={"port": 1, "received": "nawah> svc\nlab-user-1\n"})])
        verdict, reason = self.boot(leak)
        self.assertEqual(verdict, "FAIL")
        self.assertIn("lab-user-1", reason)
        self.assertIn("console.log", reason)

    def test_a_phase_forbidden_marker_in_its_received_console_transcript_fails(self):
        good = {"qemu_extra": self.script(self.GOOD)}
        case = {"expected_exit_code": 0, "ends_by": "monitor", "monitor": self.QUIT}
        ph = dict(good, forbidden_markers=["secret"], console={"port": 1, "received": "x secret y"})
        verdict, reason = self.boot(dict(case, phases=[ph, dict(good)]))
        self.assertEqual(verdict, "FAIL")
        self.assertIn("phase 1", reason)
        self.assertIn("secret (console-1.log)", reason)
        ok = dict(ph, console={"port": 1, "received": "x y"})
        self.assertEqual(self.boot(dict(case, phases=[ok, dict(good)]))[0], "PASS")

    def test_every_phase_keeps_its_console_transcript(self):
        # Security review M5: a multi-phase case writes console-<i>.log per phase (as serial-<i>.log),
        # so a later phase's session never overwrites an earlier one's transcript; a case-level
        # forbidden marker names the file it was found in.
        good = {"qemu_extra": self.script(self.GOOD)}
        case = {"expected_exit_code": 0, "ends_by": "monitor", "monitor": self.QUIT, "forbidden_markers": ["leak"],
                "phases": [dict(good, console={"port": 1, "received": "first leak"}),
                           dict(good, console={"port": 2, "received": "second"})]}
        files = {}
        verdict, reason = self.boot(case, files)
        self.assertEqual(files.get("console-1.log"), b"first leak")
        self.assertEqual(files.get("console-2.log"), b"second")
        self.assertNotIn("console.log", files)
        self.assertEqual(verdict, "FAIL")
        self.assertIn("leak (console-1.log)", reason)
        single = {"expected_exit_code": 0, "ends_by": "monitor", "monitor": self.QUIT,
                  "phases": [dict(good, console={"port": 1, "received": "only"})]}
        files = {}
        self.assertEqual(self.boot(single, files)[0], "PASS")
        self.assertEqual(files.get("console.log"), b"only")

    def test_a_retry_after_qemu_died_gets_a_fresh_console_session(self):
        # The auditor's WP-82 limit: QEMU dies by a signal, the phase is retried on a fresh image;
        # the retry needs its own console session, so neither the dead attempt's transcript nor
        # its console failures judge the case.
        script = self.script([("__signal_once__11", 0.1), ("OSX|x|k|phase=1|", 0.2)])   # then exits 33
        case = {"expected_exit_code": 33, "forbidden_markers": ["leak"], "qemu_extra": script,
                "console": {"port": 1, "attempts": [("stale leak", ["console: no prompt from the shell"]), ("fresh", [])]}}
        files = {}
        verdict, reason = self.boot(case, files)
        self.assertEqual(verdict, "PASS", reason)
        self.assertIn("qemu died with signal 11, retried", reason)
        self.assertEqual(files.get("console.log"), b"fresh")

    def test_a_phase_timeout_bounds_that_phase(self):
        import time
        slow = self.script([("boot", 8.0)])           # exits 33 after ~9.5 s
        case = {"expected_exit_code": 33, "phases": [{"qemu_extra": slow, "timeout_s": 2}]}
        begin = time.monotonic()
        verdict, reason = self.boot(case)
        self.assertEqual((verdict, reason), ("FAIL", "timeout (hang)"))
        self.assertLess(time.monotonic() - begin, 7)


    def test_disk_files_of_a_phase_rebuild_its_disk(self):
        # WP-84: a phase with its own `disk_files` gets a fresh disk with exactly those files;
        # a phase without any keeps the earlier disk (fresh only for the first) and inherits the
        # case's own `disk_files`.
        case = {"expected_exit_code": 0, "ends_by": "monitor", "monitor": self.QUIT,
                "disk_files": {"SYSTEM/SERVICES.TXT": "case.txt"}}
        good = {"qemu_extra": self.script(self.GOOD)}
        disks = []
        verdict = self.boot(dict(case, phases=[good, dict(good, disk_files={"SYSTEM/SVCMGR.ELF": "${OUT}/apps/idle.elf"}),
                                               dict(good)]), disks=disks)[0]
        self.assertEqual(verdict, "PASS")
        self.assertEqual(disks, [{"fresh": True, "files": {"SYSTEM/SERVICES.TXT": "case.txt"}},
                                 {"fresh": True, "files": {"SYSTEM/SVCMGR.ELF": "${OUT}/apps/idle.elf"}},
                                 {"fresh": False, "files": {"SYSTEM/SERVICES.TXT": "case.txt"}}])


class PrepareDiskFiles(unittest.TestCase):
    """prepare_disk's `files` (a case's `disk_files`, WP-84) on a real image read back by
    tools/fat32.py: a listed file replaces the volume file of the same name (a manifest, the
    manager's image) or is added; its source is a path under the tree (`${OUT}` = the target's
    build directory); a missing source or a destination that is not a plain volume path is
    refused before any image is written."""

    def make(self, files):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = pathlib.Path(td.name).resolve()
        real = pathlib.Path(project.__file__).resolve().parent.parent
        (root / "tools").mkdir()
        (root / "tools" / "fat32.py").symlink_to(real / "tools" / "fat32.py")
        fonts = root / "platform" / "assets" / "fonts"
        fonts.mkdir(parents=True)
        for src in project.FONT_FILES:
            (fonts / src).write_bytes(b"font")
        man = root / "platform" / "t" / "manifests"
        man.mkdir(parents=True)
        (man / "services.txt").write_text("good manifest\n")
        (root / "platform" / "t" / "lab").mkdir()
        (root / "platform" / "t" / "lab" / "bad.txt").write_text("bad manifest\n")
        apps = root / "build" / "t" / "apps"
        apps.mkdir(parents=True)
        (apps / "svcmgr.elf").write_bytes(b"svcmgr image")
        (apps / "idle.elf").write_bytes(b"idle image")
        # A file inside the tree that is a link to one outside it (the audit of WP-84).
        (root / "platform" / "t" / "lab" / "leak.txt").symlink_to("/etc/hostname")
        self.image = root / "build" / "t" / "disk.img"
        t = {"qemu": {"disk": {"size_mib": 64}}}
        # A repository of its own, and the real begin_run before prepare_disk as cmd_boot calls
        # them (WP-189 round 6: the run's revision must be the tree's own, so no fixed stand-in).
        g = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
        subprocess.run(g + ["add", "-A"], check=True)
        subprocess.run(g + ["commit", "-qm", "tree"], check=True)
        with mock.patch.object(project, "ROOT", root), mock.patch.object(project, "RUN_TREE", None):
            project.begin_run()
            img = project.prepare_disk(t, "t", fresh=True, files=files)
        return img

    def cat(self, img, path):
        r = subprocess.run([sys.executable, "-I", str(pathlib.Path(project.__file__).parent / "fat32.py"), "cat", str(img), path],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_files_replace_the_manifest_and_the_manager(self):
        img = self.make({"SYSTEM/SERVICES.TXT": "platform/t/lab/bad.txt", "SYSTEM/SVCMGR.ELF": "${OUT}/apps/idle.elf",
                         "EXTRA.TXT": "platform/t/lab/bad.txt"})
        self.assertEqual(self.cat(img, "SYSTEM/SERVICES.TXT"), b"bad manifest\n")
        self.assertEqual(self.cat(img, "SYSTEM/SVCMGR.ELF"), b"idle image")
        self.assertEqual(self.cat(img, "EXTRA.TXT"), b"bad manifest\n")
        self.assertEqual(self.cat(img, "SYSTEM/IDLE.ELF"), b"idle image")

    def test_no_files_keeps_the_volume(self):
        img = self.make(None)
        self.assertEqual(self.cat(img, "SYSTEM/SERVICES.TXT"), b"good manifest\n")
        self.assertEqual(self.cat(img, "SYSTEM/SVCMGR.ELF"), b"svcmgr image")

    def test_a_volume_file_named_twice_is_refused_by_its_name(self):
        # Round 7 (sweep L1): two disk_files naming one volume file in two cases of its letters are
        # refused by disk_file_args itself, with its reason, before any image.
        with self.assertRaises(SystemExit) as cm:
            self.make({"SYSTEM/SERVICES.TXT": "platform/t/lab/bad.txt", "system/services.txt": "platform/t/lab/bad.txt"})
        self.assertEqual(str(cm.exception), "disk_files: 'system/services.txt': the volume file is named twice")
        self.assertFalse(self.image.exists())

    def test_bad_entries_are_refused(self):
        for files in ({"SYSTEM/SERVICES.TXT": "platform/t/lab/absent.txt"},
                      {"SYSTEM/SERVICES.TXT": "/etc/hostname"},
                      {"SYSTEM/SERVICES.TXT": "../outside.txt"},
                      {"../SERVICES.TXT": "platform/t/lab/bad.txt"},
                      {"/SYSTEM/SERVICES.TXT": "platform/t/lab/bad.txt"},
                      # The audit of WP-84: an empty component, a backslash, a drive letter and a
                      # dot component are no plain volume path; a source that is a link out of
                      # the tree is no file under it; one volume file is named once, whatever
                      # the case of its letters.
                      {"SYSTEM//X.TXT": "platform/t/lab/bad.txt"},
                      {"SYSTEM\\X.TXT": "platform/t/lab/bad.txt"},
                      {"C:X.TXT": "platform/t/lab/bad.txt"},
                      {"SYSTEM/./X.TXT": "platform/t/lab/bad.txt"},
                      {"X.TXT": "platform/t/lab/leak.txt"},
                      {"SYSTEM/SERVICES.TXT": "platform/t/lab/bad.txt", "system/services.txt": "platform/t/lab/bad.txt"}):
            with self.subTest(files=files):
                with self.assertRaises(SystemExit):
                    self.make(files)
                self.assertFalse(self.image.exists(), "an image was made before the entry was refused")


def entry_text(app_id, elf):
    return f"# test entry\nid={app_id}\nelf={elf}\nname.ar=x\nname.en=x\ndeps=-\n"


class PrepareDiskRegistry(unittest.TestCase):
    """WP-189 on synthetic trees read back by tools/fat32.py: a built ELF that a registry entry
    (*.APP on the volume) names by its elf= (base lower-cased = build/<t>/apps/<stem>.elf) is at
    that path alone, never also at /SYSTEM/<STEM>.ELF; an ELF no entry names keeps that path; the
    build record build/<t>/build-record.json lists every file put on the volume with its source
    and digest and every entry with its image, and validates against evidence-build; two
    preparations of the same inputs give one volume digest and one record."""

    REAL = pathlib.Path(project.__file__).resolve().parent.parent

    def make(self, entries, elves, files=None, crates=(), lab=None, root=None, bare_crates=(), keep_failure=False,
             inside=None, own_git=True, real_run=False):
        if root is None:
            if inside is None:
                td = tempfile.TemporaryDirectory()
                self.addCleanup(td.cleanup)
                root = pathlib.Path(td.name).resolve()
            else:
                root = inside / "tree"
                root.mkdir()
            (root / "tools").mkdir()
            (root / "tools" / "fat32.py").symlink_to(self.REAL / "tools" / "fat32.py")
            fonts = root / "platform" / "assets" / "fonts"
            fonts.mkdir(parents=True)
            for src in project.FONT_FILES:
                (fonts / src).write_bytes(b"font " + src.encode())
            (root / "platform" / "t" / "manifests").mkdir(parents=True)
            (root / "platform" / "t" / "manifests" / "services.txt").write_text("good manifest\n")
            (root / "platform" / "t" / "apps").mkdir()
            for name, text in entries.items():
                (root / "platform" / "t" / "apps" / name).write_text(text, encoding="utf-8")
            (root / "platform" / "t" / "lab").mkdir()
            for name, text in (lab or {}).items():
                (root / "platform" / "t" / "lab" / name).write_bytes(text if isinstance(text, bytes) else text.encode())
            (root / "build" / "t" / "apps").mkdir(parents=True)
            for stem, data in elves.items():
                (root / "build" / "t" / "apps" / f"{stem}.elf").write_bytes(data)
            for c in crates:
                (root / "user" / "apps" / c).mkdir(parents=True)
                (root / "user" / "apps" / c / "Cargo.toml").write_text(f"[package]\nname = \"{c}\"\n")
            for c in bare_crates:
                (root / "user" / "apps" / c).mkdir(parents=True)
            # The binaries the system loads (WP-189, item 3): one named by the kernel, one by a manifest.
            (root / "kernel" / "src").mkdir(parents=True)
            (root / "kernel" / "src" / "services.rs").write_text('pub const MANAGER: &str = "/SYSTEM/SVCMGR.ELF";\n')
            (root / "platform" / "t" / "manifests" / "display.txt").write_text("display /SYSTEM/DISPLAYD.ELF\n")
            # and one a user program launches by a literal path (the red team's ECHO, user/apps/launch).
            (root / "user" / "apps" / "launch" / "src").mkdir(parents=True, exist_ok=True)
            (root / "user" / "apps" / "launch" / "src" / "main.rs").write_text('const CHILD: &[u8] = b"/SYSTEM/ECHO.ELF";\n'
                                                                              'const LOWER: &[u8] = b"/system/spin.elf";\n')
            (root / "build" / "t" / "build-id.txt").write_text("0123456789ab\n")
            # A tree with a revision, as every checkout has (item 5: source_revision is the tree's).
            g = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
            # One date, so that two trees of the same files have one revision (test_same_inputs_same_digest).
            env = dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z", GIT_COMMITTER_DATE="2026-01-01T00:00:00Z")
            if own_git:
                subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
                subprocess.run(g + ["add", "-A"], check=True)
                subprocess.run(g + ["commit", "-qm", "tree"], check=True, env=env)
        t = {"qemu": {"disk": {"size_mib": 64}}}
        self.root = root
        with mock.patch.object(project, "ROOT", root), mock.patch.object(project, "RUN_TREE", None):
            if real_run:
                project.begin_run()  # the real one, as every entry point calls it before prepare_disk
            img = project.prepare_disk(t, "t", fresh=True, files=files)
        rec = root / "build" / "t" / "build-record.json"
        return img, json.loads(rec.read_text(encoding="utf-8")) if rec.exists() else None

    def fat(self, img, *args):
        return subprocess.run([sys.executable, "-I", str(self.REAL / "tools" / "fat32.py"), *args[:1], str(img), *args[1:]],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def cat(self, img, path):
        r = self.fat(img, "cat", path)
        self.assertEqual(r.returncode, 0, f"{path}: {r.stderr}")
        return r.stdout

    def absent(self, img, path):
        self.assertNotEqual(self.fat(img, "cat", path).returncode, 0, f"{path} is on the volume")

    def files_on(self, img, d=""):
        """Every file of the volume, walked through `fat32.py ls`."""
        r = self.fat(img, "ls", *([d] if d else []))
        out = []
        for line in r.stdout.decode().splitlines():
            kind, name = line.split()[:2]
            path = f"{d}/{name}" if d else name
            if kind == "d" and name not in (".", ".."):
                out += self.files_on(img, path)
            elif kind == "f":
                out.append(path)
        return out

    def entry(self, record, entry_path):
        found = [e for e in record["entries"] if e["entry_path"] == entry_path]
        self.assertEqual(len(found), 1, record["entries"])
        return found[0]

    def sha(self, data):
        import hashlib
        return hashlib.sha256(data).hexdigest()

    def test_an_entrys_image_is_at_its_elf_path_alone(self):
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF"),
                              "NOTES.APP": entry_text("notes", "/SYSTEM/APPS/NOTES.ELF")},
                             {"clock": b"clock image", "notes": b"notes image", "svcmgr": b"svcmgr image"})
        for stem in ("clock", "notes"):
            self.assertEqual(self.cat(img, f"SYSTEM/APPS/{stem.upper()}.ELF"), f"{stem} image".encode())
            self.absent(img, f"SYSTEM/{stem.upper()}.ELF")
            self.assertEqual([p for p in self.files_on(img) if self.cat(img, p) == f"{stem} image".encode()],
                             [f"SYSTEM/APPS/{stem.upper()}.ELF"])
        self.assertEqual(self.cat(img, "SYSTEM/SVCMGR.ELF"), b"svcmgr image")

    def test_an_elf_no_entry_names_keeps_its_system_path(self):
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")},
                             {"svcmgr": b"svcmgr image", "idle": b"idle image"})
        for stem in ("svcmgr", "idle"):
            self.assertEqual(self.cat(img, f"SYSTEM/{stem.upper()}.ELF"), f"{stem} image".encode())
            self.absent(img, f"SYSTEM/APPS/{stem.upper()}.ELF")
        self.assertEqual([e["image_path"] for e in rec["entries"]], ["SYSTEM/APPS/CLOCK.ELF"])

    def test_two_entries_naming_one_image(self):
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF"),
                              "TICK.APP": entry_text("tick", "/SYSTEM/APPS/CLOCK.ELF")},
                             {"clock": b"clock image"}, crates=("clock",))
        self.assertEqual([p for p in self.files_on(img) if p.endswith("CLOCK.ELF")], ["SYSTEM/APPS/CLOCK.ELF"])
        for path, app_id in (("SYSTEM/APPS/CLOCK.APP", "clock"), ("SYSTEM/APPS/TICK.APP", "tick")):
            e = self.entry(rec, path)
            self.assertEqual((e["id"], e["image_path"], e["crate"], e["image_sha256"]),
                             (app_id, "SYSTEM/APPS/CLOCK.ELF", "user/apps/clock", self.sha(b"clock image")))

    def test_an_entry_whose_image_no_crate_builds_or_that_names_none(self):
        # NOTES names an image no crate builds: its path, no crate, no digest, nothing placed there.
        # BAD's elf= is outside /SYSTEM/APPS/ (apps.md §2 refuses it): it names no image, and the
        # built clock.elf it points at keeps /SYSTEM/CLOCK.ELF.
        img, rec = self.make({"NOTES.APP": entry_text("notes", "/SYSTEM/APPS/NOTES.ELF"),
                              "BAD.APP": entry_text("bad", "/SYSTEM/CLOCK.ELF")},
                             {"clock": b"clock image"}, crates=("clock",))
        self.absent(img, "SYSTEM/APPS/NOTES.ELF")
        self.assertEqual(self.cat(img, "SYSTEM/CLOCK.ELF"), b"clock image")
        e = self.entry(rec, "SYSTEM/APPS/NOTES.APP")
        self.assertEqual((e["image_path"], e["crate"], e["image_sha256"]), ("SYSTEM/APPS/NOTES.ELF", None, None))
        e = self.entry(rec, "SYSTEM/APPS/BAD.APP")
        self.assertEqual((e["refused"], e["image_path"], e["crate"], e["image_sha256"]), ("BAD_ELF", None, None, None))

    def test_a_disk_files_override_wins_and_the_record_names_its_bytes(self):
        # CLOCK.ELF is replaced by svc.elf as the eleven M6 cases do; NOTES.APP is replaced by a
        # lab entry naming IDLE.ELF: the record holds the bytes placed, not the build's or the
        # registry's.
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF"),
                              "NOTES.APP": entry_text("notes", "/SYSTEM/APPS/NOTES.ELF")},
                             {"clock": b"clock image", "notes": b"notes image", "svc": b"svc image", "idle": b"idle image"},
                             files={"SYSTEM/APPS/CLOCK.ELF": "${OUT}/apps/svc.elf", "SYSTEM/APPS/NOTES.APP": "platform/t/lab/notes.app"},
                             crates=("clock", "idle"), lab={"notes.app": entry_text("notes", "/SYSTEM/APPS/IDLE.ELF")})
        self.assertEqual(self.cat(img, "SYSTEM/APPS/CLOCK.ELF"), b"svc image")
        self.assertEqual(self.cat(img, "SYSTEM/SVC.ELF"), b"svc image")
        self.absent(img, "SYSTEM/CLOCK.ELF")
        self.assertEqual(self.cat(img, "SYSTEM/APPS/IDLE.ELF"), b"idle image")
        self.absent(img, "SYSTEM/IDLE.ELF")
        self.assertEqual(self.cat(img, "SYSTEM/NOTES.ELF"), b"notes image")
        e = self.entry(rec, "SYSTEM/APPS/CLOCK.APP")
        self.assertEqual((e["crate"], e["image_sha256"]), (None, self.sha(b"svc image")))
        e = self.entry(rec, "SYSTEM/APPS/NOTES.APP")
        self.assertEqual(e["entry_sha256"], self.sha(entry_text("notes", "/SYSTEM/APPS/IDLE.ELF").encode()))
        self.assertEqual((e["image_path"], e["crate"], e["image_sha256"]),
                         ("SYSTEM/APPS/IDLE.ELF", "user/apps/idle", self.sha(b"idle image")))
        self.assertIn({"volume_path": "SYSTEM/APPS/CLOCK.ELF", "source": "build/t/apps/svc.elf", "sha256": self.sha(b"svc image")},
                      rec["recipe"])

    def test_the_build_record_matches_the_volume(self):
        import jsonschema
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF"),
                              "NOTES.APP": entry_text("notes", "/SYSTEM/APPS/NOTES.ELF")},
                             {"clock": b"clock image", "svcmgr": b"svcmgr image"}, crates=("clock",))
        schema = json.loads((self.REAL / "docs" / "schemas" / "evidence-build.schema.json").read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator(schema).validate(rec)
        self.assertEqual((rec["schema_version"], rec["target"], rec["build_id"]), ("1.0.0", "t", "0123456789ab"))
        self.assertEqual(sorted(line["volume_path"] for line in rec["recipe"]), sorted(self.files_on(img)))
        for line in rec["recipe"]:
            self.assertEqual(line["sha256"], self.sha(self.cat(img, line["volume_path"])), line)
            self.assertEqual(line["sha256"], self.sha((self.root / line["source"]).read_bytes()), line)
        for e in rec["entries"]:
            self.assertEqual(e["entry_sha256"], self.sha(self.cat(img, e["entry_path"])), e)
            if e["image_sha256"] is not None:
                self.assertEqual(e["image_sha256"], self.sha(self.cat(img, e["image_path"])), e)
        self.assertEqual([(e["id"], e["image_sha256"] is None) for e in rec["entries"]], [("clock", False), ("notes", True)])

    def refused(self, entries, built, app_path, expect):
        img, rec = self.make(entries, {built: f"{built} image".encode()})
        self.assertEqual(self.cat(img, f"SYSTEM/{built.upper()}.ELF"), f"{built} image".encode())
        self.absent(img, f"SYSTEM/APPS/{built.upper()}.ELF")
        e = self.entry(rec, app_path)
        self.assertEqual((e["refused"], e["image_path"], e["crate"], e["image_sha256"], e["duplicates"]), (expect, None, None, None, []))

    def test_an_entry_the_guests_parser_refuses_names_no_image(self):
        # Each refusal of user/nawah-apps parse() and Registry::add() an entry on one volume can
        # meet; DUP_ID cannot be met (one volume holds one file per name, and FILE_NAME ties the
        # id to it). The built ELF keeps /SYSTEM/<STEM>.ELF and the record names the refusal.
        good = entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")
        cases = {
            "BAD_ELF": good.replace("elf=/SYSTEM/APPS/CLOCK.ELF", "elf=/system/apps/clock.elf"),
            "DUP_KEY": good + "elf=/SYSTEM/APPS/CLOCK.ELF\n",
            "BAD_ID": good.replace("id=clock", "id=Clock"),
            "FILE_NAME": good.replace("id=clock", "id=tick"),
            "MISSING_KEY": good.replace("deps=-\n", ""),
            "UNKNOWN_KEY": good + "Elf=/SYSTEM/APPS/CLOCK.ELF\n",
            "SYNTAX": good + "elf /SYSTEM/APPS/CLOCK.ELF\n",
            "TRUNCATED": good[:-1],
            "CONTROL_BYTE": good.replace("\n", "\r\n"),
            "TOO_LARGE": "#" + "x" * 1024 + "\n" + good,
            "BAD_NAME": good.replace("name.en=x", "name.en= x"),
            "BAD_DEPS": good.replace("deps=-", "deps=display,display"),
            "DEP_NOT_ALLOWED": good.replace("deps=-", "deps=auth"),
        }
        for name, text in cases.items():
            with self.subTest(refusal=name):
                self.refused({"CLOCK.APP": text}, "clock", "SYSTEM/APPS/CLOCK.APP", name)
        # Round 7 (sweep L126, L129a, L129c, L129d, L134): the other forms of three refusals.
        more = [("BAD_ELF", "a suffix after the path", good.replace("CLOCK.ELF", "CLOCK.ELFX")),
                ("BAD_NAME", "33 bytes", good.replace("name.en=x", "name.en=" + "x" * 33)),
                ("BAD_NAME", "a space last", good.replace("name.en=x", "name.en=x ")),
                ("BAD_NAME", "a forbidden character", good.replace("name.en=x", "name.en=x#y")),
                ("BAD_DEPS", "a letter outside a-z", good.replace("deps=-", "deps=Display"))]
        for name, form, text in more:
            with self.subTest(refusal=name, form=form):
                self.refused({"CLOCK.APP": text}, "clock", "SYSTEM/APPS/CLOCK.APP", name)
        with self.subTest(refusal="BAD_UTF8"):
            img, rec = self.make({}, {"clock": b"clock image"}, files={"SYSTEM/APPS/CLOCK.APP": "platform/t/lab/clock.app"},
                                 lab={"clock.app": good.encode().replace(b"name.en=x", b"name.en=\xff")})
            self.assertEqual(self.cat(img, "SYSTEM/CLOCK.ELF"), b"clock image")
            self.absent(img, "SYSTEM/APPS/CLOCK.ELF")
            self.assertEqual((self.entry(rec, "SYSTEM/APPS/CLOCK.APP")["refused"], self.entry(rec, "SYSTEM/APPS/CLOCK.APP")["image_path"]), ("BAD_UTF8", None))
        with self.subTest(refusal="RESERVED_ID"):
            self.refused({"SHELL.APP": entry_text("shell", "/SYSTEM/APPS/CLOCK.ELF")}, "clock", "SYSTEM/APPS/SHELL.APP", "RESERVED_ID")
        with self.subTest(refusal="TOO_MANY"):
            many = {f"APP{n:02}.APP": entry_text(f"app{n:02}", f"/SYSTEM/APPS/APP{n:02}.ELF") for n in range(1, 18)}
            img, rec = self.make(many, {f"app{n:02}": f"app{n:02} image".encode() for n in range(1, 18)})
            self.assertEqual([e["refused"] for e in rec["entries"]], [None] * 16 + ["TOO_MANY"])
            self.assertEqual(self.cat(img, "SYSTEM/APP17.ELF"), b"app17 image")
            self.assertEqual(self.cat(img, "SYSTEM/APPS/APP16.ELF"), b"app16 image")

    def test_a_crate_is_recorded_only_with_its_cargo_toml(self):
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF"),
                              "NOTES.APP": entry_text("notes", "/SYSTEM/APPS/NOTES.ELF")},
                             {"clock": b"clock image", "notes": b"notes image"}, crates=("notes",), bare_crates=("clock",))
        self.assertEqual(self.entry(rec, "SYSTEM/APPS/CLOCK.APP")["crate"], None)
        self.assertEqual(self.entry(rec, "SYSTEM/APPS/NOTES.APP")["crate"], "user/apps/notes")

    def test_an_entry_may_not_take_a_system_binary(self):
        # SVCMGR is named by a string of kernel/src, DISPLAYD by a manifest: an entry naming either
        # is refused before any volume is made.
        for stem in ("svcmgr", "displayd", "echo", "spin"):
            with self.subTest(stem=stem):
                with self.assertRaises(SystemExit) as cm:
                    self.make({"X.APP": entry_text("x", f"/SYSTEM/APPS/{stem.upper()}.ELF")}, {stem: b"system image"})
                # Round 7: refused by the decision before the volume, not by the record's second look.
                self.assertEqual(str(cm.exception), f"prepare_disk: SYSTEM/APPS/X.APP names the image of /SYSTEM/{stem.upper()}.ELF, a binary the system loads")
                self.assertFalse((self.root / "build" / "t" / "disk.img").exists())
                self.assertFalse((self.root / "build" / "t" / "build-record.json").exists())

    def test_the_committed_entries_name_no_system_binary(self):
        system = project.system_binaries("pc-qemu")
        self.assertIn("SYSTEM/SVCMGR.ELF", system)
        self.assertTrue({"SYSTEM/ECHO.ELF", "SYSTEM/SPIN.ELF"} <= system, sorted(system))  # launched by user programs
        t = json.loads((self.REAL / "platform" / "pc-qemu" / "target.json").read_text(encoding="utf-8"))
        sets = [{}]
        def walk(o):
            if isinstance(o, dict):
                if isinstance(o.get("disk_files"), dict):
                    sets.append(o["disk_files"])
                for v in o.values():
                    walk(v)
            elif isinstance(o, list):
                for v in o:
                    walk(v)
        walk(t)
        apps = sorted((self.REAL / "platform" / "pc-qemu" / "apps").glob("*.APP"))
        for files in sets:
            order = [(f"SYSTEM/APPS/{a.name.upper()}", a.read_bytes()) for a in apps if f"SYSTEM/APPS/{a.name.upper()}" not in {d.upper() for d in files}]
            order += [(d.upper(), (self.REAL / s).read_bytes()) for d, s in files.items() if project.APP_ENTRY_RE.fullmatch(d.upper())]
            for path, (app_id, image, why) in project.read_registry(order).items():
                self.assertNotIn(image and "SYSTEM/" + image.rsplit("/", 1)[1], system, (files, path))

    def test_a_refusal_or_a_failed_volume_leaves_no_old_record_or_disk(self):
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")}, {"clock": b"clock image"})
        t = {"qemu": {"disk": {"size_mib": 64}}}
        out = self.root / "build" / "t"
        with mock.patch.object(project, "ROOT", self.root), mock.patch.object(project, "RUN_TREE", None):
            with self.assertRaises(SystemExit):
                project.prepare_disk(t, "t", fresh=True, files={"SYSTEM/X.TXT": "platform/t/lab/absent.txt"})
            self.assertEqual([p.name for p in (out / "disk.img", out / "build-record.json") if p.exists()], [])
            project.prepare_disk(t, "t", fresh=True)
            self.assertTrue((out / "build-record.json").exists())
            # Round 7 (E3): a source of the recipe missing is refused by name, neither file left.
            src, dst = next(iter(project.FONT_FILES.items()))
            font = self.root / "platform" / "assets" / "fonts" / src
            data = font.read_bytes()
            font.unlink()
            with self.assertRaises(SystemExit) as cm:
                project.prepare_disk(t, "t", fresh=True)
            self.assertEqual(str(cm.exception), f"prepare_disk: the source of SYSTEM/FONTS/{project.ascii_upper(dst)} is missing: platform/assets/fonts/{src}; no volume is made")
            self.assertEqual([p.name for p in (out / "disk.img", out / "build-record.json") if p.exists()], [])
            font.write_bytes(data)
            project.prepare_disk(t, "t", fresh=True)
            self.assertTrue((out / "build-record.json").exists())
            # The volume build fails: fat32.py is given a file in a directory the volume lacks (round 6:
            # a missing source now fails earlier, when the recipe's digests are read before the volume).
            with self.assertRaises(subprocess.CalledProcessError):
                project.prepare_disk(t, "t", fresh=True, files={"NODIR/X.TXT": "platform/t/manifests/services.txt"})
            self.assertEqual([p.name for p in (out / "disk.img", out / "build-record.json") if p.exists()], [])

    def test_a_record_the_check_refuses_leaves_neither_file(self):
        t = {"qemu": {"disk": {"size_mib": 64}}}
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")}, {"clock": b"clock image"})
        out = self.root / "build" / "t"
        with mock.patch.object(project, "ROOT", self.root), mock.patch.object(project, "RUN_TREE", None), \
                mock.patch.object(project, "check_build_record", lambda r: ["planted refusal"]):
            with self.assertRaises(SystemExit):
                project.prepare_disk(t, "t", fresh=True)
        self.assertEqual([p.name for p in (out / "disk.img", out / "build-record.json") if p.exists()], [])

    def neither(self):
        out = self.root / "build" / "t"
        self.assertEqual([p.name for p in (out / "disk.img", out / "build-record.json") if p.exists()], [])

    def prepare(self, **kw):
        t = {"qemu": {"disk": {"size_mib": 64}}}
        with mock.patch.object(project, "ROOT", self.root), mock.patch.object(project, "RUN_TREE", None):
            return project.prepare_disk(t, "t", **kw)

    def test_an_entry_a_case_places_may_not_take_a_system_binary(self):
        # B1: the refusal holds for an entry placed through disk_files too (the red team's s4).
        for stem in ("svcmgr", "echo"):
            with self.subTest(stem=stem):
                with self.assertRaises(SystemExit) as cm:
                    self.make({}, {stem: b"system image"}, files={"SYSTEM/APPS/X.APP": "platform/t/lab/x.app"},
                              lab={"x.app": entry_text("x", f"/SYSTEM/APPS/{stem.upper()}.ELF")})
                self.assertIn(f"SYSTEM/{stem.upper()}.ELF", str(cm.exception))
                self.neither()

    def test_a_tree_without_a_revision_makes_no_volume(self):
        # A2: no revision, no volume; the old volume and record are removed first (round 2 item 4).
        import shutil
        self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")}, {"clock": b"clock image"})
        shutil.rmtree(self.root / ".git")
        with self.assertRaises(SystemExit) as cm:
            self.prepare(fresh=True)
        self.assertIn("source revision cannot be read", str(cm.exception))
        self.neither()

    def outer_repo(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        outer = pathlib.Path(td.name).resolve()
        g = ["git", "-C", str(outer), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "init", "-q", "-b", "main", str(outer)], check=True)
        subprocess.run(g + ["commit", "-q", "--allow-empty", "-m", "outer"], check=True)
        return outer

    def test_the_revision_is_this_trees_alone(self):
        # C1: a tree with no repository of its own inside another (R3), or one GIT_DIR points
        # elsewhere for (R4), has no revision of its own: no volume, neither file.
        # R4-dir: GIT_DIR alone, with no GIT_WORK_TREE, leaves git's top level at the tree itself and
        # its HEAD the other repository's: only the cleaned environment refuses it.
        for attack in ("R3", "R4", "R4-dir"):
            with self.subTest(attack=attack):
                outer = self.outer_repo()
                if attack == "R3":
                    with self.assertRaises(SystemExit) as cm:
                        self.make({}, {"idle": b"idle image"}, inside=outer, own_git=False)
                else:
                    env = {"GIT_DIR": str(outer / ".git")}
                    if attack == "R4":
                        env["GIT_WORK_TREE"] = str(outer)
                    with mock.patch.dict(os.environ, env):
                        if attack == "R4-dir":
                            os.environ.pop("GIT_WORK_TREE", None)
                        with self.assertRaises(SystemExit) as cm:
                            self.make({}, {"idle": b"idle image"}, own_git=False)
                self.assertIn("source revision cannot be read", str(cm.exception))
                self.neither()

    def test_a_tree_and_a_worktree_of_it_give_their_own_revision(self):
        # The control: the tree's own repository, also with GIT_DIR naming another one; and a git
        # worktree of that repository (as the agents' work trees are), made by `git worktree add`.
        outer = self.outer_repo()
        self.make({}, {"idle": b"idle image"})
        head = subprocess.run(["git", "-C", str(self.root), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        outer_head = subprocess.run(["git", "-C", str(outer), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        self.assertNotEqual(head, outer_head)
        for env in ({"GIT_DIR": str(outer / ".git"), "GIT_WORK_TREE": str(outer)}, {"GIT_DIR": str(outer / ".git")}):
            with self.subTest(env=sorted(env)):
                with mock.patch.dict(os.environ, env):
                    if "GIT_WORK_TREE" not in env:
                        os.environ.pop("GIT_WORK_TREE", None)
                    self.prepare(fresh=True)
                rec = json.loads((self.root / "build" / "t" / "build-record.json").read_text(encoding="utf-8"))
                self.assertEqual(rec["source_revision"], head)
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        wt = pathlib.Path(td.name).resolve() / "wt"
        subprocess.run(["git", "-C", str(self.root), "worktree", "add", "-q", "--detach", str(wt)], check=True)
        self.assertTrue((wt / ".git").is_file())
        # The worktree gets a commit of its own, so that its HEAD is not the tree's.
        subprocess.run(["git", "-C", str(wt), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                        "commit", "-q", "--allow-empty", "-m", "worktree"], check=True)
        wt_head = subprocess.run(["git", "-C", str(wt), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        self.assertNotEqual(wt_head, head)
        tree, self.root = self.root, wt
        try:
            self.prepare(fresh=True)
        finally:
            self.root = tree
        rec = json.loads((wt / "build" / "t" / "build-record.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["source_revision"], wt_head)

    def head(self, root):
        return subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()

    def test_a_run_tree_of_another_repository_makes_no_volume(self):
        # Round 6, D1: through the REAL begin_run (no stand-in), as every entry point calls it
        # before prepare_disk: the run's revision (the shared git(), which keeps GIT_* and climbs
        # to an outer repository) names another repository's HEAD; no volume, neither file.
        outer = self.outer_repo()
        outer_head = self.head(outer)
        with self.subTest(attack="GIT_DIR alone naming another repository"):
            self.make({}, {"idle": b"idle image"})
            head = self.head(self.root)
            self.assertNotEqual(head, outer_head)
            with mock.patch.dict(os.environ, {"GIT_DIR": str(outer / ".git")}):
                os.environ.pop("GIT_WORK_TREE", None)
                with self.assertRaises(SystemExit) as cm:
                    self.make({}, {"idle": b"idle image"}, root=self.root, real_run=True)
            self.assertIsNone(project.RUN_TREE)
            self.assertEqual(str(cm.exception), f"prepare_disk: the run's revision {outer_head!r} is not the tree's own {head!r}; no volume is made")
            self.neither()
        with self.subTest(attack="a tree with no repository of its own inside another"):
            with self.assertRaises(SystemExit) as cm:
                self.make({}, {"idle": b"idle image"}, inside=outer, own_git=False, real_run=True)
            self.assertIsNone(project.RUN_TREE)
            self.assertEqual(str(cm.exception), "prepare_disk: the tree's source revision cannot be read (its own repository gave None); no volume is made without it")
            self.neither()
        with self.subTest(control="the tree's own repository"):
            img, rec = self.make({}, {"idle": b"idle image"}, real_run=True)
            self.assertIsNone(project.RUN_TREE)
            self.assertEqual(rec["source_revision"], self.head(self.root))
            self.assertEqual(self.cat(img, "SYSTEM/IDLE.ELF"), b"idle image")

    def test_a_source_changed_before_the_volume_is_made_is_refused(self):
        # Round 6, D2: the recipe's digests are taken from the sources before the volume is made
        # and compared with the bytes read back from the volume: a source that changes in between
        # (the seam: the function that runs fat32.py) leaves neither file.
        self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")}, {"clock": b"clock image"})
        real = project.run_fat32
        def change_then_make(cmd):
            (self.root / "build" / "t" / "apps" / "clock.elf").write_bytes(b"another image")
            real(cmd)
        with mock.patch.object(project, "run_fat32", change_then_make):
            with self.assertRaises(SystemExit) as cm:
                self.prepare(fresh=True)
        self.assertEqual(str(cm.exception), "build record: recipe: SYSTEM/APPS/CLOCK.ELF: the bytes on the volume are not those the recipe read from build/t/apps/clock.elf")
        self.neither()

    def test_the_record_holds_the_volumes_bytes_not_the_sources_after(self):
        # Round 6, D2: a source changed once the volume is made does not change the record: every
        # line's digest is that of the bytes the test reads back from the volume.
        self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")}, {"clock": b"clock image"})
        real = project.run_fat32
        def make_then_change(cmd):
            real(cmd)
            (self.root / "build" / "t" / "apps" / "clock.elf").write_bytes(b"another image")
            (self.root / "platform" / "t" / "apps" / "CLOCK.APP").write_text(entry_text("clock", "/SYSTEM/APPS/NOTES.ELF"))
        with mock.patch.object(project, "run_fat32", make_then_change):
            img = self.prepare(fresh=True)
        rec = json.loads((self.root / "build" / "t" / "build-record.json").read_text(encoding="utf-8"))
        for line in rec["recipe"]:
            self.assertEqual(line["sha256"], self.sha(self.cat(img, line["volume_path"])), line)
        e = self.entry(rec, "SYSTEM/APPS/CLOCK.APP")
        self.assertEqual((e["image_path"], e["image_sha256"]), ("SYSTEM/APPS/CLOCK.ELF", self.sha(b"clock image")))

    def test_the_record_names_the_volume(self):
        # Round 6, D3: volume_sha256 is the sha256 of disk.img as made; an image changed before the
        # record is written (the seam: check_build_record) is refused, neither file left.
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")}, {"clock": b"clock image"})
        self.assertEqual(rec["volume_sha256"], self.sha(img.read_bytes()))
        real = project.check_build_record
        def change_then_check(record):
            data = bytearray(img.read_bytes())
            data[-1] ^= 0xFF  # a byte of the raw pattern tail, outside every file
            img.write_bytes(bytes(data))
            return real(record)
        with mock.patch.object(project, "check_build_record", change_then_check):
            with self.assertRaises(SystemExit) as cm:
                self.prepare(fresh=True)
        self.assertEqual(str(cm.exception), "build record: volume_sha256 is not the sha256 of build/t/disk.img as it is written")
        self.neither()

    def test_an_entry_rewritten_after_the_decision_is_refused(self):
        # Round 7, E1: the placement is decided on the entries as read before the volume; the
        # record's registry is the one read back from the volume, and the decision and the
        # system-binary rule are applied to it again. The seam (build_recipe, after the decision)
        # rewrites CLOCK.APP to name SVCMGR's image: refused with its reasons, neither file.
        self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")}, {"clock": b"clock image", "svcmgr": b"svcmgr image"})
        real = project.build_recipe
        def rewrite(text):
            def then_recipe(cmd):
                (self.root / "platform" / "t" / "apps" / "CLOCK.APP").write_text(text)
                return real(cmd)
            return then_recipe
        with mock.patch.object(project, "build_recipe", rewrite(entry_text("clock", "/SYSTEM/APPS/SVCMGR.ELF"))):
            with self.assertRaises(SystemExit) as cm:
                self.prepare(fresh=True)
        self.assertEqual(str(cm.exception), "build record: registry: SYSTEM/APPS/CLOCK.APP on the volume is not the entry the placement was decided on; "
                                            "registry: SYSTEM/APPS/CLOCK.APP names the image of /SYSTEM/SVCMGR.ELF, a binary the system loads")
        self.neither()
        # The control: the same seam writing the same entry back makes the volume and its record.
        (self.root / "platform" / "t" / "apps" / "CLOCK.APP").write_text(entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF"))
        with mock.patch.object(project, "build_recipe", rewrite(entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF"))):
            img = self.prepare(fresh=True)
        self.assertEqual(self.cat(img, "SYSTEM/APPS/CLOCK.ELF"), b"clock image")
        self.assertTrue((self.root / "build" / "t" / "build-record.json").exists())

    def test_an_entry_removed_after_the_decision_is_refused(self):
        # Round 8 (the red team's R03): CALC.APP, beside CLOCK.APP, is removed once the decision has
        # read it (the seam: the first read_registry): the volume's registry lacks an entry the
        # placement was decided on: refused with its reason, neither file.
        self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF"), "CALC.APP": entry_text("calc", "/SYSTEM/APPS/CALC.ELF")},
                  {"clock": b"clock image"})
        real = project.read_registry
        calls = []
        def remove_after_the_decision(order):
            out = real(order)
            calls.append(1)
            if len(calls) == 1:
                (self.root / "platform" / "t" / "apps" / "CALC.APP").unlink()
            return out
        with mock.patch.object(project, "read_registry", remove_after_the_decision):
            with self.assertRaises(SystemExit) as cm:
                self.prepare(fresh=True)
        self.assertEqual(str(cm.exception), "build record: registry: SYSTEM/APPS/CALC.APP on the volume is not the entry the placement was decided on")
        self.neither()

    def test_the_system_binaries_are_read_from_the_manifests_the_volume_takes(self):
        # Round 8 (sweep L178): the volume takes platform/<t>/manifests/*.txt alone; a binary named
        # only by a file there of another suffix is no binary the system loads, and an entry may name it.
        self.make({}, {"idle": b"idle image"})
        (self.root / "platform" / "t" / "manifests" / "notes.md").write_text("other /SYSTEM/OTHER.ELF\n")
        with mock.patch.object(project, "ROOT", self.root):
            system = project.system_binaries("t")
        self.assertIn("SYSTEM/DISPLAYD.ELF", system)
        self.assertNotIn("SYSTEM/OTHER.ELF", system)
        (self.root / "platform" / "t" / "apps" / "OTHER.APP").write_text(entry_text("other", "/SYSTEM/APPS/OTHER.ELF"))
        (self.root / "build" / "t" / "apps" / "other.elf").write_bytes(b"other image")
        img = self.prepare(fresh=True)
        self.assertEqual(self.cat(img, "SYSTEM/APPS/OTHER.ELF"), b"other image")
        self.absent(img, "NOTES.MD")

    def test_an_image_changed_during_the_registry_read_back_is_refused(self):
        # Round 7, E2: volume_sha256 is the digest of the bytes the read-back saw; an image changed
        # inside the second read_registry (the volume's) is refused, neither file left.
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")}, {"clock": b"clock image"})
        real = project.read_registry
        calls = []
        def change_on_the_second(order):
            calls.append(1)
            if len(calls) == 2:
                data = bytearray(img.read_bytes())
                data[-1] ^= 0xFF
                img.write_bytes(bytes(data))
            return real(order)
        with mock.patch.object(project, "read_registry", change_on_the_second):
            with self.assertRaises(SystemExit) as cm:
                self.prepare(fresh=True)
        self.assertEqual(len(calls), 2)
        self.assertEqual(str(cm.exception), "build record: volume_sha256 is not the sha256 of build/t/disk.img as it is written")
        self.neither()

    def test_a_kept_disk_is_not_remade(self):
        # Round 7, E8 (sweep L18): fresh=False on an existing disk keeps its bytes and its record
        # (bytes and modification time) as they were.
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")}, {"clock": b"clock image"})
        record = self.root / "build" / "t" / "build-record.json"
        state = lambda: (self.sha(img.read_bytes()), img.stat().st_mtime_ns, record.read_bytes(), record.stat().st_mtime_ns)
        before = state()
        self.assertEqual(self.prepare(fresh=False), img)
        self.assertEqual(state(), before)

    def test_an_app_file_outside_the_registry_directory_is_no_entry(self):
        # Round 7 (sweep L262): a *.APP a case places outside SYSTEM/APPS/ is no registry entry.
        img, rec = self.make({}, {"idle": b"idle image"}, files={"SYSTEM/X.APP": "platform/t/lab/x.app"},
                             lab={"x.app": entry_text("x", "/SYSTEM/APPS/IDLE.ELF")})
        self.assertEqual(rec["entries"], [])
        self.assertEqual(self.cat(img, "SYSTEM/IDLE.ELF"), b"idle image")
        self.assertEqual(self.cat(img, "SYSTEM/X.APP"), entry_text("x", "/SYSTEM/APPS/IDLE.ELF").encode())

    def test_the_verdicts_inputs_hold_the_tools_the_cases_run(self):
        # Round 6, D5: the cases execute tools/schemas_gen.py (build_record_schema_errors) and read
        # volumes back with tools/fat32.py: a change of either stales TST-M5-LAB-TOOL's verdict.
        suite = next(s for s in project.HOST_SUITES["M5"] if s["id"] == "TST-M5-LAB-TOOL")
        for path in ("tools/schemas_gen.py", "tools/fat32.py", "tools/project.py", "tests/test_monitor_steps.py",
                     "platform/pc-qemu/target.json"):
            self.assertIn(path, suite["inputs"])
        # Round 7, E5: what the cases read from the committed tree (system_binaries, the committed entries).
        for glob in ("platform/pc-qemu/apps/*.APP", "platform/pc-qemu/manifests/*", "kernel/src/**/*.rs", "user/**/*.rs"):
            self.assertIn(glob, suite["input_globs"])

    def test_a_record_the_schema_refuses_leaves_neither_file(self):
        # A2: an empty build id is refused by evidence-build (minLength 1) when the record is written.
        self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")}, {"clock": b"clock image"})
        (self.root / "build" / "t" / "build-id.txt").write_text("")
        with self.assertRaises(SystemExit) as cm:
            self.prepare(fresh=True)
        self.assertIn("build_id", str(cm.exception))
        self.neither()

    def test_the_host_folds_ascii_alone(self):
        # A3: lib.rs check_file_name (eq_ignore_ascii_case) refuses a file ſ.APP for id=s (FILE_NAME);
        # an elf= base outside ASCII is BAD_ELF; an ASCII name of another case is the same name.
        reg = project.read_registry([("SYSTEM/APPS/\u017f.APP", entry_text("s", "/SYSTEM/APPS/S.ELF").encode()),
                                     ("SYSTEM/APPS/CLOCK.APP", entry_text("clock", "/SYSTEM/APPS/\u017fPIN.ELF").encode()),
                                     ("SYSTEM/APPS/NOTES.APP", entry_text("notes", "/SYSTEM/APPS/NOTES.ELF").encode())])
        self.assertEqual([why for _, _, why in reg.values()], ["FILE_NAME", "BAD_ELF", None])
        self.assertEqual(project.ascii_upper("\u017f.app"), "\u017f.APP")

    def test_the_seventeenth_entry_in_volume_order_is_refused(self):
        # B3: the manager reads the directory's listing in its order (user/apps/svcmgr/src/main.rs
        # load_apps, dir_list then one entry per line), the order the files were put on the volume:
        # the registry's sixteen first, a case's own entry after them.
        many = {f"APP{n:02}.APP": entry_text(f"app{n:02}", f"/SYSTEM/APPS/APP{n:02}.ELF") for n in range(1, 17)}
        img, rec = self.make(many, {f"app{n:02}": f"app{n:02} image".encode() for n in range(0, 17)},
                             files={"SYSTEM/APPS/APP00.APP": "platform/t/lab/app00.app"},
                             lab={"app00.app": entry_text("app00", "/SYSTEM/APPS/APP00.ELF")})
        self.assertEqual([(e["entry_path"], e["refused"]) for e in rec["entries"]][-2:],
                         [("SYSTEM/APPS/APP16.APP", None), ("SYSTEM/APPS/APP00.APP", "TOO_MANY")])
        self.assertEqual(self.cat(img, "SYSTEM/APP00.ELF"), b"app00 image")
        self.assertEqual(self.cat(img, "SYSTEM/APPS/APP16.ELF"), b"app16 image")

    def test_a_kept_preparation_without_a_disk_makes_one(self):
        # B4 (s12): fresh=False keeps a disk that exists; with none it makes one, and its record.
        self.make({}, {"idle": b"idle image"})
        out = self.root / "build" / "t"
        (out / "disk.img").unlink()
        (out / "build-record.json").unlink()
        img = self.prepare(fresh=False)
        self.assertEqual(self.cat(img, "SYSTEM/IDLE.ELF"), b"idle image")
        self.assertTrue((out / "build-record.json").exists())

    def test_the_recipe_is_in_the_order_the_volume_was_given(self):
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")}, {"clock": b"clock image", "idle": b"idle image"},
                             files={"EXTRA.TXT": "platform/t/manifests/services.txt"})
        order = [line["volume_path"] for line in rec["recipe"]]
        self.assertEqual(order, ["HELLO.TXT", "PATTERN.BIN", "DIR/INNER.TXT", "SYSTEM/APPS/CLOCK.ELF", "SYSTEM/IDLE.ELF"]
                         + [f"SYSTEM/FONTS/{d}" for d in project.FONT_FILES.values()]
                         + ["SYSTEM/APPS/CLOCK.APP", "SYSTEM/DISPLAY.TXT", "SYSTEM/SERVICES.TXT", "EXTRA.TXT"])
        for d in ("", "DIR", "SYSTEM", "SYSTEM/APPS", "SYSTEM/FONTS"):
            listed = [p for p in self.files_on(img) if p.rsplit("/", 1)[0] == d or (not d and "/" not in p)]
            self.assertEqual(listed, [p for p in order if p in listed], d)

    def test_the_source_revision_is_the_trees(self):
        img, rec = self.make({}, {"idle": b"idle image"})
        head = subprocess.run(["git", "-C", str(self.root), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        self.assertRegex(head, "^[0-9a-f]{40}$")
        self.assertEqual(rec["source_revision"], head)

    def test_an_entrys_duplicates_are_listed(self):
        img, rec = self.make({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF"),
                              "NOTES.APP": entry_text("notes", "/SYSTEM/APPS/NOTES.ELF")},
                             {"clock": b"clock image", "notes": b"notes image"}, files={"SYSTEM/COPY.ELF": "${OUT}/apps/clock.elf"})
        self.assertEqual(self.entry(rec, "SYSTEM/APPS/CLOCK.APP")["duplicates"], ["SYSTEM/COPY.ELF"])
        self.assertEqual(self.entry(rec, "SYSTEM/APPS/NOTES.APP")["duplicates"], [])

    def test_same_inputs_same_digest(self):
        args = ({"CLOCK.APP": entry_text("clock", "/SYSTEM/APPS/CLOCK.ELF")}, {"clock": b"clock image", "idle": b"idle image"})
        img1, rec1 = self.make(*args)
        d1 = self.sha(img1.read_bytes())
        img2, rec2 = self.make(*args, root=self.root)
        img3, rec3 = self.make(*args)
        self.assertIsNotNone(rec1, "no build record")
        self.assertEqual(self.sha(img2.read_bytes()), d1)
        self.assertEqual(self.sha(img3.read_bytes()), d1)
        self.assertEqual(rec2, rec1)
        self.assertEqual(rec3, rec1)


class ConsoleReceived(unittest.TestCase):
    """The real ConsoleSession (WP-82) against a TCP peer acting as the guest's shell:
    `received` is every byte the guest sent, a guest line starting `>>> ` included, and none of
    the lab's own `>>> ` lines, which stay in the transcript (console.log)."""

    def test_received_is_the_guests_bytes_only(self):
        import socket
        import threading
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        port = srv.getsockname()[1]

        def guest():
            c, _ = srv.accept()
            c.sendall(b"nawah sh 1\nnawah> ")
            buf = b""
            while b"\n" not in buf:
                buf += c.recv(64)
            c.sendall(b"out-of-guest\n>>> guest-forbidden\nnawah> ")
            c.recv(64)
            c.close()
        th = threading.Thread(target=guest, daemon=True); th.start()
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            spec = {"port": port, "script": [{"send": "echo lab-sent", "expect": ["out-of-guest"]}]}
            cs = project.ConsoleSession(spec, td / "console.log", td / "serial.log", 10)
            cs.start()
            cs.thread.join(10)
            failures = cs.finish()
            th.join(5); srv.close()
            self.assertEqual(failures, [])
            self.assertIn(b"out-of-guest", cs.received)
            self.assertIn(b"nawah sh 1", cs.received)
            self.assertNotIn(b"lab-sent", cs.received)
            # Provenance, not prefix (security review L1): a guest line that looks like the
            # lab's own `>>> ` echo is still the guest's and still checked.
            self.assertIn(b">>> guest-forbidden", cs.received)
            self.assertIn(b">>> echo lab-sent", (td / "console.log").read_bytes())


class MonitorAllowList(unittest.TestCase):
    """WP-188: the monitor lines a case may send. A line goes to QEMU's monitor as `line + "\n"`,
    so a line that is not matched whole (or that holds a line break) would carry a second
    command (`drive_add`, `migrate`, `screendump /any/path`) into the host's QEMU."""

    class Started(Exception):
        pass

    def boot(self, case, as_boot_oracle=False):
        """cmd_boot on `case` with every way to a boot stubbed to record its name and stop:
        (the calls made, the verdicts written). `as_boot_oracle`: `case` is the target's
        boot_oracle and cmd_boot gets no suite case (a plain `boot`)."""
        case = dict({"id": "T", "test_id": "T", "oracle": "o", "required_markers": [], "timeout_s": 20}, **case)
        calls, verdicts = [], []

        def started(name):
            def f(*a, **k):
                calls.append(name)
                raise self.Started(name)
            return f
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td).resolve()
            out = root / "build" / "fake"
            out.mkdir(parents=True)
            (out / "build-id.txt").write_text("bid")
            (out / "K.EFI").write_bytes(b"k")
            run_dir = root / "run"
            run_dir.mkdir()
            t = {"build": {"artifact": "${OUT}/K.EFI", "inputs": []}, "qemu": {"boot_timeout_s": 20},
                 "boot_oracle": case if as_boot_oracle else {"test_id": "B"}}
            with mock.patch.multiple(project, ROOT=root, load_target=lambda n: t, begin_run=lambda: None,
                                     prepare_esp=started("prepare_esp"), prepare_disk=started("prepare_disk"),
                                     qemu_cmd=started("qemu_cmd"), run_qemu_monitored=started("run_qemu_monitored"),
                                     run_logged=started("run_logged"), new_run_dir=lambda slug: ("rid", run_dir),
                                     write_run=lambda *a, **k: None, digests_for=lambda *a: {},
                                     keep_artifact=lambda *a: "k", attach_evidence=lambda *a: None,
                                     write_verdict=lambda d, rid, tid, v, *a, reason=None, **k: verdicts.append((v, reason))):
                try:
                    rc = project.cmd_boot("fake", suite_case=None if as_boot_oracle else case)
                except self.Started:
                    rc = None
        return rc, calls, verdicts

    def assertRefusedBeforeBoot(self, case, needle, as_boot_oracle=False):
        rc, calls, verdicts = self.boot(case, as_boot_oracle)
        self.assertEqual(calls, [], "a refused monitor line must stop the case before any image or QEMU start")
        self.assertEqual(len(verdicts), 1)
        verdict, reason = verdicts[0]
        self.assertEqual(verdict, "ERROR")
        self.assertIn("LAB_ERROR: monitor line refused", reason)
        self.assertIn(needle, reason)
        self.assertNotEqual(rc, 0)

    @staticmethod
    def monitor(*lines):
        return {"steps": [{"after": "ready", "commands": ["sendkey a"], "gap_s": 0.1},
                          {"after": "next", "commands": list(lines), "gap_s": 0.1}]}

    def test_a_case_level_verb_outside_the_list_is_refused_before_any_boot(self):
        self.assertRefusedBeforeBoot({"monitor": self.monitor("drive_add 0 if=none,file=/etc/shadow")}, "drive_add")
        self.assertRefusedBeforeBoot({"monitor": {"after": "ready", "commands": ["migrate exec:sh"], "gap_s": 0.1}}, "migrate")

    def test_a_phase_level_verb_outside_the_list_is_refused_before_any_boot(self):
        good = {"qemu_extra": [], "monitor": self.monitor("sendkey b")}
        bad = {"qemu_extra": [], "monitor": self.monitor("drive_add 0 if=none,file=/etc/shadow")}
        self.assertRefusedBeforeBoot({"phases": [good, bad]}, "phase 2")
        # a phase's monitor stands even when the case has a good one of its own
        self.assertRefusedBeforeBoot({"monitor": self.monitor("quit"), "phases": [bad]}, "drive_add")

    def test_a_line_is_matched_whole_and_holds_no_control_character(self):
        for line in ("sendkey a\ndrive_add 0 if=none", "sendkey a\n", "sendkey a\rdrive_add 0", "sendkey\ta",
                     "quit\x00", "sendkey a\x7f", "sendkey a drive_add 0 if=none", "quit now", "mouse_button 1 2"):
            with self.subTest(line=line):
                self.assertNotEqual(project.monitor_refusals({"monitor": self.monitor(line)}), [])
                self.assertRefusedBeforeBoot({"monitor": self.monitor(line)}, repr(line))

    def test_a_screendump_names_only_the_runs_screen(self):
        for line in ("screendump /tmp/x", "screendump ${SCREEN:../x}", "screendump ${SCREEN} /tmp/x",
                     "screendump ${SCREEN:}", "screendump ${SCREEN}x", "screendump ${DISK}", "screendump"):
            with self.subTest(line=line):
                self.assertNotEqual(project.monitor_refusals({"monitor": self.monitor(line)}), [])
                self.assertRefusedBeforeBoot({"monitor": self.monitor(line)}, repr(line))

    def test_phases_that_are_not_a_list_of_objects_are_refused_before_any_boot(self):
        bad = {"after": "x", "commands": ["drive_add 0 if=none"], "gap_s": 0.1}
        self.assertRefusedBeforeBoot({"phases": {"a": {"monitor": bad}}}, "phases is not a list")
        self.assertRefusedBeforeBoot({"phases": ["x", {"monitor": bad}]}, "phase 1: not an object")

    def test_a_monitor_that_is_not_a_step_object_is_refused_before_any_boot(self):
        for monitor in (None, ["drive_add 0"], "drive_add 0", {"steps": {"commands": ["drive_add 0"]}},
                        {"steps": "drive_add 0"}):
            with self.subTest(monitor=monitor):
                self.assertRefusedBeforeBoot({"monitor": monitor}, "case: monitor is not a step object")
                self.assertRefusedBeforeBoot({"phases": [{"monitor": monitor}]}, "phase 1: monitor is not a step object")

    def test_a_step_without_a_commands_list_is_refused_before_any_boot(self):
        # a string would go out letter by letter, each letter a monitor line of its own
        for step in ({"after": "x", "commands": "drive_add 0 if=none"}, {"after": "x"},
                     {"after": "x", "commands": None}, "sendkey a"):
            with self.subTest(step=step):
                self.assertRefusedBeforeBoot({"monitor": {"steps": [step]}}, "case: a step without a commands list")
                self.assertRefusedBeforeBoot({"phases": [{"monitor": {"steps": [step]}}]}, "phase 1: a step without a commands list")

    def test_the_boot_oracles_monitor_is_checked(self):
        # a plain `boot` runs the target's boot_oracle: its monitor is held to the same list
        self.assertRefusedBeforeBoot({"monitor": self.monitor("drive_add 0 if=none")}, "drive_add", as_boot_oracle=True)

    def test_the_forms_are_pinned_to_what_the_committed_cases_use(self):
        # the committed cases hold `key-down ret` / `key-up ret` alone, no sendkey hold time, mouse
        # moves of at most four digits, and screen tags of letters, digits, `_` and `-`
        for line in ("key-down a", "key-up shift", "key-down ret ret", "key-down ret;x", "sendkey a 100",
                     "mouse_move 10000 5", "mouse_move 5 -10000", "screendump ${SCREEN:a.b}",
                     "screendump ${SCREEN:..}", ["drive_add 0"], 5, None):
            with self.subTest(line=line):
                self.assertNotEqual(project.monitor_refusals({"monitor": self.monitor(line)}), [])
                self.assertRefusedBeforeBoot({"monitor": self.monitor(line)}, repr(line))

    def test_the_allowed_forms_are_accepted(self):
        lines = ["sendkey a", "sendkey ctrl-alt-delete", "mouse_move 10 5", "mouse_move -331 -367",
                 "mouse_button 1", "key-down ret", "key-up ret", "screendump ${SCREEN}",
                 "screendump ${SCREEN:after-login_2}", "quit"]
        case = {"monitor": self.monitor(*lines), "phases": [{"monitor": {"after": "x", "commands": lines, "gap_s": 0.5}}]}
        self.assertEqual(project.monitor_refusals(case), [])
        rc, calls, verdicts = self.boot(case)
        self.assertEqual((calls[:1], verdicts), (["prepare_esp"], []), "an allowed case goes on to its boot")

    def test_every_committed_case_and_phase_complies(self):
        t = json.loads((pathlib.Path(project.__file__).resolve().parent.parent / "platform" / "pc-qemu" / "target.json").read_text())
        cases = [c for suite in t["suites"].values() for c in suite] + [t["boot_oracle"]]
        case_level = sum("monitor" in c for c in cases)
        phase_level = sum("monitor" in ph for c in cases for ph in c.get("phases") or [])
        self.assertGreater(len(cases), 1)
        self.assertGreater(phase_level, 0, "the walk must reach the phases' monitors")
        for c in cases:
            with self.subTest(case=c.get("id")):
                self.assertEqual(project.monitor_refusals(c), [])
        print(f"\nMonitorAllowList: {len(cases) - 1} committed cases and the boot oracle, "
              f"{case_level} case-level and {phase_level} phase-level monitors, all on the allow-list")


def copies_case(**kw):
    """A case with copies that passes every check at load (WP-181): a plain copy booted first,
    then a copy without CALC.APP, each by one phase."""
    return dict({"copies": [{"name": "plain"}, {"name": "no-calc", "remove": "SYSTEM/APPS/CALC.APP"}],
                 "phases": [{"copy": "plain"}, {"copy": "no-calc"}]}, **kw)


QEMUS = ("qemu-system-x86_64", "qemu-system-aarch64")


class CopiesAdmission(unittest.TestCase):
    """WP-181: a case may declare `copies` of the ordinary recipe's disk (a plain copy, or one
    file removed or replaced), each booted by one phase that names it. At load, before any image
    or QEMU start (MonitorAllowList's seam: none of the stubbed prepare_esp, prepare_disk,
    qemu_cmd, run_qemu_monitored or run_logged is called; the fake QEMU binaries on PATH serve the
    qemu.binary checks alone), such a case is refused with a lab error when its definition fails a
    check, and, until WP-201's runner exists, when it passes them."""

    RECIPE = ("SYSTEM/APPS/CALC.APP", "SYSTEM/CALC.ELF")

    @staticmethod
    def full(case):
        return dict({"id": "T", "test_id": "T", "oracle": "o", "required_markers": [], "timeout_s": 20}, **case)

    def boot(self, case, binary="qemu-system-x86_64", qemu_in_tree=False, suite=None, path=None, record="held",
             as_boot_oracle=False):
        """cmd_boot on `case` (as the target's boot_oracle, with no suite case, when `as_boot_oracle`),
        or cmd_test on `suite` (its first case through the real cmd_boot, a later one marked reached
        in self.reached): (rc, the boot calls made, the verdicts), run from a directory outside the
        tree. The build record's recipe holds RECIPE (`record` "held"), or it is absent (None) or
        invalid JSON ("garbage") or a JSON array (a list). PATH is one directory holding a fake QEMU of each name, outside the
        tree, or inside it (`qemu_in_tree`), or `path(root, away)`; the tree's root holds one too,
        found only through a relative PATH entry."""
        calls, verdicts, self.reached = [], [], []

        def started(name):
            def f(*a, **k):
                calls.append(name)
                raise MonitorAllowList.Started(name)
            return f
        here = os.getcwd()
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as away:
            root, away = pathlib.Path(td).resolve(), pathlib.Path(away).resolve()
            out = root / "build" / "fake"
            out.mkdir(parents=True)
            (out / "build-id.txt").write_text("bid")
            (out / "K.EFI").write_bytes(b"k")
            (out / "K2.EFI").write_bytes(b"k")   # the target's bytes under another name
            if record == "held":
                (out / "build-record.json").write_text(json.dumps(
                    {"recipe": [{"volume_path": v, "source": "x", "sha256": "0" * 64} for v in self.RECIPE], "entries": []}))
            elif record == "garbage":
                (out / "build-record.json").write_text("{not json")
            elif isinstance(record, list):
                (out / "build-record.json").write_text(json.dumps(record))
            for d, names in ((root / "bin", QEMUS), (away / "bin", QEMUS), (root, QEMUS[:1])):
                d.mkdir(exist_ok=True)
                for name in names:
                    (d / name).write_text("#!/bin/sh\nexit 0\n")
                    (d / name).chmod(0o755)
            run_dir = root / "run"
            run_dir.mkdir()
            t = {"build": {"artifact": "${OUT}/K.EFI", "inputs": []}, "qemu": {"boot_timeout_s": 20, "binary": binary},
                 "boot_oracle": self.full(case) if as_boot_oracle else {"test_id": "B"}, "suites": {"S": suite or []}}
            real = project.cmd_boot

            def one(name, test_id=None, suite_case=None):
                if suite_case is not suite[0]:
                    self.reached.append(suite_case["id"])
                    return 0
                try:
                    return real(name, suite_case=suite_case)
                except MonitorAllowList.Started:
                    return 0
            env = dict(project.os.environ, PATH=path(root, away) if path else str((root if qemu_in_tree else away) / "bin"))
            with mock.patch.dict(project.os.environ, env, clear=True), \
                    mock.patch.multiple(project, ROOT=root, load_target=lambda n: t, begin_run=lambda: None,
                                        prepare_esp=started("prepare_esp"), prepare_disk=started("prepare_disk"),
                                        qemu_cmd=started("qemu_cmd"), run_qemu_monitored=started("run_qemu_monitored"),
                                        run_logged=started("run_logged"), new_run_dir=lambda slug: ("rid", run_dir),
                                        write_run=lambda *a, **k: None, digests_for=lambda *a: {},
                                        keep_artifact=lambda *a: "k", attach_evidence=lambda *a: None,
                                        cmd_boot=one if suite else real,
                                        write_verdict=lambda d, rid, tid, v, *a, reason=None, **k: verdicts.append((tid, v, reason))):
                os.chdir(away)
                try:
                    if suite:
                        rc = project.cmd_test("fake", "S")
                    elif as_boot_oracle:
                        rc = project.cmd_boot("fake")
                    else:
                        rc = project.cmd_boot("fake", suite_case=self.full(case))
                except MonitorAllowList.Started:
                    rc = None
                finally:
                    os.chdir(here)
        return rc, calls, verdicts

    def assertRefused(self, case, needle, **kw):
        rc, calls, verdicts = self.boot(case, **kw)
        self.assertEqual(calls, [], "the case must stop before any image or QEMU start")
        self.assertEqual([v for _, v, _ in verdicts], ["ERROR"])
        reason = verdicts[0][2]
        self.assertTrue(reason.startswith("LAB_ERROR: "), reason)
        self.assertIn(needle, reason)
        self.assertEqual(rc, 1)
        return reason

    def test_a_case_with_copies_that_passes_its_checks_is_refused_until_copies_run(self):
        # no case with copies boots the ordinary disk in silence (comment 7324394487)
        reason = self.assertRefused(copies_case(), "the runner does not run a case with copies yet")
        self.assertNotIn("refused:", reason)

    def test_a_case_with_copies_names_the_targets_own_artifact_alone(self):
        # the names compared as written: another name of the same bytes is refused (comment 7344667073)
        reason = self.assertRefused(copies_case(artifact="${OUT}/K.EFI"), "does not run a case with copies yet")
        self.assertNotIn("artifact", reason)
        for other in ("${OUT}/K2.EFI", "build/fake/K.EFI", "", None):
            with self.subTest(artifact=other):
                self.assertRefused(copies_case(artifact=other), f"artifact {other!r} is not the target's own")

    def test_a_case_with_copies_declares_no_disk_files_or_qemu_extra(self):
        for field, value in (("disk_files", {"SYSTEM/X.TXT": "x"}), ("qemu_extra", ["-snapshot"])):
            with self.subTest(field=field):
                self.assertRefused(copies_case(**{field: value}), f"{field} on the case")
                self.assertRefused(copies_case(phases=[{"copy": "plain"}, {"copy": "no-calc", field: value}]), f"{field} on phase 2")

    def test_a_host_check_of_a_case_with_copies_names_no_disk(self):
        for arg in ("${DISK}", "--image=${DISK}", "${DISK:no-calc}"):
            with self.subTest(arg=arg):
                self.assertRefused(copies_case(host_checks=[["python3", "-I", "tools/fat32.py", "ls", arg]]), "a host check names the disk")
        checks = [["python3", "-V"], ["python3", "-I", "tools/fat32.py", "ls", "${DISK}"]]
        self.assertRefused(copies_case(host_checks=checks), "a host check names the disk")

    def test_malformed_copies_are_refused(self):
        bad_form = "copy 1: replace is not {volume_path, source} with a plain relative source"
        for copies, needle in (
                ({"name": "plain"}, "copies is not a non-empty list of objects"),
                ([], "copies is not a non-empty list of objects"),
                (["plain"], "copies is not a non-empty list of objects"),
                ([{"name": "Plain"}], "copy 1: name 'Plain' is not"),
                ([{"name": "plain"}, {"name": "plain"}], "copy 2: name 'plain' twice"),
                ([{"name": "plain", "disk": "x"}], "copy 1: fields outside name, remove and replace: ['disk']"),
                ([{"name": "plain", "remove": "SYSTEM/CALC.ELF", "replace": {"volume_path": "SYSTEM/CALC.ELF", "source": "x"}}],
                 "copy 1: both remove and replace"),
                ([{"name": "plain", "remove": 5}], "copy 1: remove is not a volume path"),
                ([{"name": "plain", "replace": "SYSTEM/CALC.ELF=x"}], bad_form),
                ([{"name": "plain", "replace": {"volume_path": "SYSTEM/CALC.ELF", "source": "x", "extra": "y"}}], bad_form),
                ([{"name": "plain", "replace": {"volume_path": "SYSTEM/CALC.ELF", "source": "../x"}}], bad_form),
                ([{"name": "plain", "replace": {"volume_path": "SYSTEM/CALC.ELF", "source": "/etc/passwd"}}], bad_form)):
            with self.subTest(copies=copies):
                self.assertRefused({"copies": copies, "phases": [{"copy": "plain"}]}, needle)

    def test_the_phases_name_the_copies_one_to_one_and_the_first_a_plain_copy(self):
        two = [{"name": "plain"}, {"name": "no-calc", "remove": "SYSTEM/APPS/CALC.APP"}]
        for phases, needle in (
                (None, "a case with copies has no phases"),
                ([{"copy": "plain"}, {}], "phase 2 names no copy"),
                ([{"copy": "plain"}, {"copy": "other"}], "phase 2 names copy 'other', which the case does not declare"),
                ([{"copy": "plain"}, {"copy": "plain"}, {"copy": "no-calc"}], "copy 'plain' is booted by phases 1 and 2"),
                ([{"copy": "plain"}], "copy 'no-calc' is booted by no phase"),
                ([{"copy": "no-calc"}, {"copy": "plain"}], "phase 1 boots copy 'no-calc', a derived copy")):
            with self.subTest(phases=phases):
                self.assertRefused({"copies": two} if phases is None else {"copies": two, "phases": phases}, needle)

    def test_a_copys_volume_path_is_held_to_check_build_records_rule(self):
        for vol, needle in (("system/apps/calc.app", "is not in upper case"),
                            ("SYSTEM/APPS/./CALC.APP", "is not a plain volume path"),
                            ("SYSTEM/APPS/CALC.APP.", "is not a plain volume path")):
            with self.subTest(vol=vol):
                self.assertRefused(copies_case(copies=[{"name": "plain"}, {"name": "no-calc", "remove": vol}]), f"copy 2: {vol} {needle}")
        # one function: what it says, both callers say
        t = {"build": {"artifact": "${OUT}/K.EFI"}, "qemu": {"binary": "qemu-system-x86_64"}}
        with mock.patch.object(project, "volume_path_problems", return_value=["RULE"]):
            self.assertIn("copy 2: RULE", project.copies_refusals(copies_case(), t, {"recipe": [], "entries": []}))
            self.assertIn("recipe: RULE", project.check_build_record(
                {"recipe": [{"volume_path": "SYSTEM/CALC.ELF", "source": "x", "sha256": "0" * 64}], "entries": []}))

    def test_a_copy_names_only_what_the_build_record_holds(self):
        for copy in ({"name": "no-clock", "remove": "SYSTEM/APPS/CLOCK.APP"},
                     {"name": "no-clock", "replace": {"volume_path": "SYSTEM/APPS/CLOCK.APP", "source": "tests/x.app"}}):
            with self.subTest(copy=copy):
                self.assertRefused({"copies": [{"name": "plain"}, copy], "phases": [{"copy": "plain"}, {"copy": "no-clock"}]},
                                   "copy 2: SYSTEM/APPS/CLOCK.APP is no line of the build record")

    def test_qemu_is_named_by_its_binary_alone_and_found_outside_the_tree(self):
        for binary in ("/usr/bin/qemu-system-x86_64", "./qemu-system-x86_64", "qemu-system-x86_64 ", "qemu-system-arm", None):
            with self.subTest(binary=binary):
                self.assertRefused(copies_case(), f"qemu.binary {binary!r} is not exactly", binary=binary)
        self.assertRefused(copies_case(), "qemu.binary 'qemu-system-x86_64' resolves to a file inside the tree: bin/qemu-system-x86_64",
                           qemu_in_tree=True)
        for binary in ("qemu-system-x86_64", "qemu-system-aarch64"):
            with self.subTest(binary=binary):
                self.assertNotIn("qemu.binary", self.assertRefused(copies_case(), "does not run a case with copies yet", binary=binary))

    def test_a_phase_naming_a_copy_in_a_case_without_copies_is_refused(self):
        # new for a case without copies
        self.assertRefused({"phases": [{}, {"copy": "plain"}]}, "phase 2 names a copy in a case without copies")

    def test_a_suite_goes_on_past_a_refused_case_and_fails(self):
        # comment 7345710134: the next case runs and the suite's exit code stays 1
        a, b = dict(self.full(copies_case()), id="A"), dict(self.full({}), id="B")
        rc, calls, verdicts = self.boot(None, suite=[a, b])
        self.assertEqual((calls, [v for _, v, _ in verdicts], self.reached, rc), ([], ["ERROR"], ["B"], 1))

    def test_an_ordinary_case_with_disk_files_keeps_its_path(self):
        # a control (comment 7323299337): no refusal, the case goes on to its boot (M680 fails it)
        rc, calls, verdicts = self.boot({"disk_files": {"SYSTEM/X.TXT": "x"}, "phases": [{}, {"qemu_extra": []}]})
        self.assertEqual((calls[:1], verdicts), (["prepare_esp"], []), "an ordinary case with disk_files goes on to its boot")

    def test_the_committed_cases_declare_no_copies_and_pass(self):
        # a control over the three targets' committed cases (M680 fails it)
        top = pathlib.Path(project.__file__).resolve().parent.parent / "platform"
        names = ("pc-qemu", "pc-qemu-e0", "virt-qemu-aarch64")
        self.assertEqual(sorted(p.parent.name for p in top.glob("*/target.json")), sorted(names))
        seen = 0
        for name in names:
            t = json.loads((top / name / "target.json").read_text())
            cases = [c for suite in t.get("suites", {}).values() for c in suite] + [t[k] for k in ("boot_oracle",) if k in t]
            for c in cases:
                with self.subTest(target=name, case=c.get("id")):
                    self.assertNotIn("copies", c)
                    self.assertFalse(any(isinstance(ph, dict) and "copy" in ph for ph in c.get("phases") or []))
                    self.assertEqual(project.copies_refusals(c, t, None), [])
                seen += 1
        self.assertGreater(seen, len(names))
        print(f"\nCopiesAdmission: {seen} committed cases of {len(names)} targets, none with copies, none refused")


    # Round 2 (the auditor's B1-B4, the red team's BLOCKING 1-2, S1, S3 and S6).
    def test_a_case_with_copies_never_resolves_an_artifact_of_its_own(self):
        # B1: refused by its own checks before any artifact is resolved; the suite goes on, exit 1
        for other in ("${OUT}/MISSING.EFI", "/etc/hostname", "../x.efi", "build/../../x", 5):
            with self.subTest(artifact=other):
                a, b = dict(self.full(copies_case(artifact=other)), id="A"), dict(self.full({}), id="B")
                try:
                    rc, calls, verdicts = self.boot(None, suite=[a, b])
                except BaseException as e:  # noqa: B036 - SystemExit included: the suite must not stop
                    self.fail(f"{other!r}: {type(e).__name__}: {e}")
                self.assertEqual((calls, [v for _, v, _ in verdicts], self.reached, rc), ([], ["ERROR"], ["B"], 1))
                self.assertIn(f"artifact {other!r} is not the target's own", verdicts[0][2])

    def test_the_boot_oracle_is_held_to_the_same_checks(self):
        # BLOCKING 2: `boot <target>` with no suite case runs the target's boot_oracle (RT-A)
        for oracle, needle in ((copies_case(), "does not run a case with copies yet"),
                               ({"phases": [{"copy": "plain"}]}, "phase 1 names a copy in a case without copies")):
            with self.subTest(oracle=oracle):
                self.assertRefused(oracle, needle, as_boot_oracle=True)

    def test_the_lab_tools_inputs_hold_the_three_targets(self):
        # B2: a change to any target whose cases these cases read makes their verdict stale
        lab = next(c for c in project.HOST_SUITES["M5"] if c["id"] == "TST-M5-LAB-TOOL")
        want = {f"platform/{n}/target.json" for n in ("pc-qemu", "pc-qemu-e0", "virt-qemu-aarch64")}
        self.assertLessEqual(want, set(project.host_case_inputs(lab)))

    def test_a_relative_or_linked_path_entry_is_resolved_as_the_launch_resolves_it(self):
        # B3, S1: QEMU is launched with cwd=ROOT, so `.` and an empty PATH entry are the tree's
        # root whatever the tool's working directory (here outside the tree)
        for entries in ([".", "{away}/bin"], ["", "{away}/bin"]):
            with self.subTest(entries=entries):
                self.assertRefused(copies_case(), "qemu.binary 'qemu-system-x86_64' resolves to a file inside the tree: qemu-system-x86_64",
                                   path=lambda root, away: os.pathsep.join(e.format(away=away) for e in entries))

        def dir_link(root, away):
            (away / "link").symlink_to(root / "bin")
            return str(away / "link")

        def file_link(root, away):
            (away / "lnk").mkdir()
            (away / "lnk" / "qemu-system-x86_64").symlink_to(root / "bin" / "qemu-system-x86_64")
            return str(away / "lnk")
        # a symbolic link outside the tree to the tree's bin directory or to its binary (RT-F)
        for path in (dir_link, file_link):
            with self.subTest(path=path.__name__):
                self.assertRefused(copies_case(), "resolves to a file inside the tree: bin/qemu-system-x86_64", path=path)

    def test_a_missing_or_unreadable_build_record_holds_no_line(self):
        # S3, RT-B
        for record in (None, "garbage"):
            with self.subTest(record=record):
                self.assertRefused(copies_case(), "copy 2: SYSTEM/APPS/CALC.APP is no line of the build record", record=record)

    def test_a_json_array_is_not_a_build_record(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "build-record.json"
            path.write_text('["placeholder"]', encoding="utf-8")
            self.assertIsNone(project.build_record_or_none(path))
        self.assertRefused(copies_case(), "copy 2: SYSTEM/APPS/CALC.APP is no line of the build record",
                           record=["placeholder"])

    def test_the_copy_refusal_is_recorded_under_the_suite_cases_test_id(self):
        rc, calls, verdicts = self.boot(dict(copies_case(), id="case", test_id="case-test"))
        self.assertEqual((rc, calls), (1, []))
        self.assertEqual([(tid, v) for tid, v, _ in verdicts], [("case-test", "ERROR")])

    def test_a_first_phase_on_a_replaced_copy_is_refused(self):
        # S3, RT-C
        case = {"copies": [{"name": "r", "replace": {"volume_path": "SYSTEM/CALC.ELF", "source": "tests/x.elf"}}, {"name": "plain"}],
                "phases": [{"copy": "r"}, {"copy": "plain"}]}
        self.assertRefused(case, "phase 1 boots copy 'r', a derived copy")

    def test_a_copy_name_is_matched_whole(self):
        # S3, RT-D: a valid head with an invalid tail
        for name in ("plain/../x", "a b", "a" * 17, "plain\n", "1disk", "-disk"):
            with self.subTest(name=name):
                self.assertRefused({"copies": [{"name": name}], "phases": [{"copy": name}]}, f"copy 1: name {name!r} is not")

    def test_a_null_or_empty_copy_in_a_case_without_copies_is_refused(self):
        # S3, RT-E
        for value in (None, ""):
            with self.subTest(value=value):
                self.assertRefused({"phases": [{"copy": value}]}, "phase 1 names a copy in a case without copies")

    def test_misplaced_copies_keys_are_refused(self):
        # S6: `copy` on the case or `copies` on a phase would boot the ordinary disk in silence
        self.assertRefused({"copy": "plain", "phases": [{}]}, "copy on the case")
        self.assertRefused(copies_case(copy="plain"), "copy on the case")
        self.assertRefused({"phases": [{}, {"copies": [{"name": "plain"}]}]}, "copies on phase 2")


if __name__ == "__main__":
    unittest.main(verbosity=2)
