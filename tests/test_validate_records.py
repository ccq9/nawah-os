#!/usr/bin/env python3
"""Acceptance tests for `project.py validate-records` (OS-EXEC-AR 3.2, section 7.1):
rejects a missing required field, a duplicate id, a missing reference, a dependency cycle,
an illegal state transition and a stale/mismatched evidence verdict; accepts a valid set."""
import contextlib, copy, unittest.mock, hashlib, importlib.util, io, json, os, shutil, signal, subprocess, sys, tempfile, unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TMP = Path(tempfile.mkdtemp(prefix="nawah-validate-"))
# A private copy of project.py rooted at TMP. Under `unittest discover` another module has
# usually imported `project` already (rooted at the repo), and NAWAH_ROOT must not leak into
# the environment the other modules' subprocesses inherit.
_prev_root = os.environ.get("NAWAH_ROOT")
os.environ["NAWAH_ROOT"] = str(TMP)
_spec = importlib.util.spec_from_file_location("project_validate_tmp", REPO / "tools" / "project.py")
project = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(project)
if _prev_root is None:
    del os.environ["NAWAH_ROOT"]
else:
    os.environ["NAWAH_ROOT"] = _prev_root
# The copy writes its records and evidence under TMP. A preflight's NAWAH_SCRATCH_EVIDENCE,
# inherited from the suite runner, would switch off its evidence registry and fail the cases
# that check it (2026-10-25: two cases failed under preflight, passed under CI).
project.SCRATCH = None
# The copy's oracle source (WP-92): one host case whose text equals base_records' TST-M0-001,
# so the oracle-equality rule holds on the base set; the repository's own suites stay theirs.
project.HOST_SUITES = {"M0": [{"id": "TST-M0-001", "command": ["true"], "oracle": "exit 0", "inputs": [], "input_globs": []}]}

SV = "1.0.0"

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def base_records():
    req = {"id": "REQ-M0-001", "statement": "s", "rationale": "r", "source": "prompt 3.2 §1", "origin": "user_requirement",
           "priority": "must", "release": "R1", "stage": "M0", "dependencies": [], "contract_refs": [], "failure_cases": ["f"],
           "acceptance": "a", "test_ids": ["TST-M0-001"], "implementation_status": "planned", "evidence_refs": []}
    stage = {"id": "M0", "name": "bootstrap decisions", "depends_on": [], "entry_conditions": ["e"], "exit_conditions": ["x"], "gate_status": "open"}
    wi = {"id": "WP-00", "stage": "M0", "requirement_ids": ["REQ-M0-001"], "depends_on": [], "inputs": ["i"], "files": ["docs/ENVIRONMENT.md"],
          "contract_refs": [], "actions": ["a"], "acceptance": "a", "test_ids": ["TST-M0-001"], "commands": ["python3 tools/project.py validate-records"],
          "status": "planned", "status_history": ["planned"], "evidence_refs": [], "blocker": None}
    tst = {"id": "TST-M0-001", "requirement_ids": ["REQ-M0-001"], "layer": "host_unit", "oracle": "exit 0", "command": "x", "verdict": "NOT_RUN", "evidence_refs": []}
    return {"requirements": [req], "stages": [stage], "work-items": [wi], "tests": [tst]}

def write_all(recs):
    docs = TMP / "docs"
    if docs.exists(): shutil.rmtree(docs)
    shutil.copytree(REPO / "docs" / "schemas", docs / "schemas")
    for name, lst in recs.items():
        (docs / f"{name}.json").write_text(json.dumps({"schema_version": SV, "records": lst}, ensure_ascii=False, indent=1))
    (TMP / "docs" / "ENVIRONMENT.md").write_text("x")

def make_evidence(recs, test_id, verdict="PASS", input_rel="docs/ENVIRONMENT.md", corrupt_digest=False, oracle="exit 0"):
    d = TMP / "evidence" / "20260101T000000Z-deadbeef-001"
    if d.exists(): shutil.rmtree(d)
    d.mkdir(parents=True)
    dig = sha((TMP / input_rel).read_bytes())
    if corrupt_digest: dig = "0" * 64
    inputs = {input_rel: dig}
    combined = sha("\n".join(f"{k}={v}" for k, v in sorted(inputs.items())).encode())
    run = {"schema_version": SV, "run_id": d.name, "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:00:01+00:00",
           "source_revision": "deadbeef", "dirty_state": False, "host": {}, "target": "host", "worker": "test", "purpose": "unit", "commands": ["x"], "exit_code": 0}
    v = {"schema_version": SV, "run_id": d.name, "test_id": test_id, "verdict": verdict, "oracle": oracle, "expected": "e", "observed": "o",
         "inputs_digest": combined, "inputs": inputs, "claim_tag": "source_backed_fact"}
    (d / "run.json").write_text(json.dumps(run)); (d / "verdict.json").write_text(json.dumps(v)); (d / "digests.json").write_text(json.dumps(inputs))
    for f in ("command.txt", "stdout.log", "stderr.log"): (d / f).write_text("")
    (d / "exit_code").write_text("0\n")
    return f"evidence/{d.name}"

# WP-185: a run as import-ci-evidence leaves it (ADR-0026): run.json of schema 1.1.0 with the CI
# identity of the run that produced it, and import.json, the receipt naming that same run. The
# cases that run --gate build their runs with it: the gate refuses a cited 1.0.0 run without a
# receipt (check c), which is what make_evidence writes.
CI_RUN = {"run_id": "4242", "run_attempt": 1, "workflow": "verify", "event": "push", "sha": "a" * 40, "head_sha": "a" * 40, "ref": "refs/heads/x"}

def fresh_evidence():
    """An empty evidence/ under TMP: the gate reads every run there (check e), and runs other
    cases leave behind (a host case's ERROR run of TST-M0-001, dated today) would be newer runs
    of a gate case's tests."""
    if (TMP / "evidence").exists(): shutil.rmtree(TMP / "evidence")

def make_imported_evidence(test_id, verdict="PASS", name="20260101T000000Z-deadbeef-001", input_rel="docs/ENVIRONMENT.md", oracle="exit 0"):
    d = TMP / "evidence" / name
    if d.exists(): shutil.rmtree(d)
    d.mkdir(parents=True)
    inputs = {input_rel: sha((TMP / input_rel).read_bytes())}
    combined = sha("\n".join(f"{k}={v}" for k, v in sorted(inputs.items())).encode())
    run = {"schema_version": "1.1.0", "run_id": name, "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:00:01+00:00",
           "source_revision": "a" * 40, "dirty_state": False, "host": {}, "target": "host", "worker": "verification-runner", "purpose": "unit",
           "commands": ["x"], "exit_code": 0, "ci": dict(CI_RUN)}
    v = {"schema_version": SV, "run_id": name, "test_id": test_id, "verdict": verdict, "oracle": oracle, "expected": "e", "observed": "o",
         "inputs_digest": combined, "inputs": inputs, "claim_tag": "source_backed_fact"}
    receipt = {"ci_run_id": CI_RUN["run_id"], "conclusion": "success", "head_sha": CI_RUN["head_sha"], "event": "push", "run_attempt": 1,
               "workflow": "verify", "evidence_branch_commit": "b" * 40, "imported_at": "2026-01-01T00:00:00Z",
               "importer": {"worker": "verification-runner", "identity": "x"}}
    (d / "run.json").write_text(json.dumps(run)); (d / "verdict.json").write_text(json.dumps(v)); (d / "digests.json").write_text(json.dumps(inputs))
    (d / "import.json").write_text(json.dumps(receipt))
    for f in ("command.txt", "stdout.log", "stderr.log"): (d / f).write_text("")
    (d / "exit_code").write_text("0\n")
    return f"evidence/{name}"

def as_legacy_run(rel):
    """The run `rel` as a run of schema 1.0.0 with no receipt (what make_evidence writes)."""
    d = TMP / rel
    run = json.loads((d / "run.json").read_text()); run.pop("ci", None); run.update(schema_version=SV, worker="test")
    (d / "run.json").write_text(json.dumps(run)); (d / "import.json").unlink()

def git_in_tmp(*args):
    """git in the scratch repository of TMP (case f); never the repository's own tree."""
    r = subprocess.run(["git", "-c", "user.email=x@x", "-c", "user.name=x", "-c", "commit.gpgsign=false", *args],
                       cwd=TMP, capture_output=True, text=True, check=True)
    return r.stdout.strip()

@contextlib.contextmanager
def checkpointed(active=True):
    """WP-185 (the state file under --gate): the gate stands on a checkpoint, so a tree with no
    state file and no scratch repository gets both for the one validation: the records committed
    in a scratch git repository at TMP, docs/project-state.json at that commit and naming the step
    the records give, and the owner's order (WP-00); all of it removed afterwards, so the next
    validation of the case sees the tree it built. A case that builds its own state file or
    repository (the f case, Position) is left as it is."""
    docs = TMP / "docs"
    if not active or (docs / "project-state.json").exists() or (TMP / ".git").exists():
        yield; return
    made = [p for p in (docs / "policies", docs / "prompt") if not p.exists()]
    try:
        if docs / "policies" in made:
            policy("5. **الترتيب:** WP-00.")
        recs = {n: json.loads((docs / f"{n}.json").read_text())["records"] for n in ("work-items", "requirements") if (docs / f"{n}.json").exists()}
        pos = project.derive_position(recs.get("work-items", []), recs.get("requirements", []), project.read_plan_order())
        state_file(current_task=pos["current_task"], next_action=pos["next_action"])
        git_in_tmp("init", "-q"); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "checkpoint")
        state_file(current_task=pos["current_task"], next_action=pos["next_action"], source_revision=git_in_tmp("rev-parse", "HEAD"))
        yield
    finally:
        shutil.rmtree(TMP / ".git", True)
        if (docs / "project-state.json").exists(): (docs / "project-state.json").unlink()
        for p in made: shutil.rmtree(p, True)

class ValidateRecords(unittest.TestCase):
    def run_validate(self, recs):
        write_all(recs)
        return project.validate_records(verbose=False)

    def test_valid_set_passes(self):
        self.assertEqual(self.run_validate(base_records()), 0)

    def test_missing_required_field(self):
        r = base_records(); del r["requirements"][0]["acceptance"]
        self.assertEqual(self.run_validate(r), 50)

    def test_duplicate_id(self):
        r = base_records(); r["tests"].append(copy.deepcopy(r["tests"][0]))
        self.assertEqual(self.run_validate(r), 50)

    def test_missing_reference(self):
        r = base_records(); r["work-items"][0]["requirement_ids"] = ["REQ-M0-999"]
        self.assertEqual(self.run_validate(r), 50)

    def test_dependency_cycle(self):
        r = base_records()
        w2 = copy.deepcopy(r["work-items"][0]); w2["id"] = "WP-01"; w2["depends_on"] = ["WP-00"]
        r["work-items"][0]["depends_on"] = ["WP-01"]; r["work-items"].append(w2)
        self.assertEqual(self.run_validate(r), 50)

    def test_illegal_transition(self):
        r = base_records(); r["work-items"][0]["status"] = "done"; r["work-items"][0]["status_history"] = ["planned", "done"]
        self.assertEqual(self.run_validate(r), 50)

    def test_superseded_requires_superseder_and_blocks_dependants(self):
        r = base_records()
        w2 = copy.deepcopy(r["work-items"][0]); w2["id"] = "WP-01"; w2["depends_on"] = []
        r["work-items"][0]["status"] = "superseded"; r["work-items"][0]["status_history"] = ["planned", "superseded"]
        r["work-items"].append(w2)
        self.assertEqual(self.run_validate(r), 50)  # no superseded_by
        r["work-items"][0]["superseded_by"] = "WP-01"
        self.assertEqual(self.run_validate(r), 0)
        w2["depends_on"] = ["WP-00"]
        self.assertEqual(self.run_validate(r), 50)  # depending on a superseded item

    def test_done_requires_passing_tests_and_evidence(self):
        r = base_records(); r["work-items"][0]["status"] = "done"; r["work-items"][0]["status_history"] = ["planned", "active", "done"]
        self.assertEqual(self.run_validate(r), 50)

    def test_evidence_mismatch_is_rejected(self):
        r = base_records(); write_all(r)
        ev = make_evidence(r, "TST-M0-001", corrupt_digest=True)
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [ev]
        write_all(r)  # rewrite records; evidence dir stays
        # Policy (ADR-0001 §evidence, project.py): a verdict whose inputs no longer match is
        # suspended (warning, exit 0) by default and an error under --strict (gates, CI).
        self.assertEqual(project.validate_records(verbose=False), 0)
        self.assertEqual(project.validate_records(verbose=False, strict=True), 50)

    def test_an_earlier_schema_error_does_not_skip_later_evidence(self):
        # One evidence directory's schema error must not switch off the exit-code, digest and
        # staleness checks of every directory validated after it.
        r = base_records(); t2 = copy.deepcopy(r["tests"][0]); t2["id"] = "TST-M0-002"; r["tests"].append(t2)
        r["requirements"][0]["test_ids"].append("TST-M0-002"); write_all(r)
        bad = TMP / "evidence" / "20260101T000000Z-deadbeef-009"
        if bad.exists(): shutil.rmtree(bad)
        (TMP / make_evidence(r, "TST-M0-001")).rename(bad)
        v = json.loads((bad / "verdict.json").read_text()); v["verdict"] = "BOGUS"; (bad / "verdict.json").write_text(json.dumps(v))
        later = make_evidence(r, "TST-M0-002")
        (TMP / later / "exit_code").write_text("1\n")  # disagrees with run.json
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [f"evidence/{bad.name}"]
        r["tests"][1]["verdict"] = "PASS"; r["tests"][1]["evidence_refs"] = [later]
        write_all(r)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(project.validate_records(verbose=True), 50)
        self.assertIn("schema", out.getvalue())
        self.assertIn(f"evidence {later}: exit_code file (1) != run.json (0)", out.getvalue())

    def test_environment_failures_are_errors_not_failures(self):
        # A command missing from the host and a toolchain that could not be downloaded are
        # environment errors (ERROR), never product failures (FAIL).
        log = TMP / "env.log"
        self.assertEqual(project.run_logged(["/nonexistent/nawah-tool"], TMP, log, log, 10), project.E_NOT_FOUND)
        self.assertIn("NOT_FOUND: /nonexistent/nawah-tool", log.read_text())
        self.assertTrue(project.env_failed(project.E_NOT_FOUND, ""))
        self.assertTrue(project.env_failed(1, "info: syncing\nerror: could not download file from 'https://static.rust-lang.org/x'"))
        self.assertTrue(project.env_failed(1, "error: toolchain '1.97.0-x86_64-unknown-linux-gnu' is not installed"))
        self.assertFalse(project.env_failed(1, "FAILED (failures=1)\nAssertionError: 2 != 3"))
        # A product test that only quotes the words (a traceback shows its source line indented)
        # keeps its FAIL.
        self.assertFalse(project.env_failed(1, '  File "t.py", line 9\n    check("error: could not download")\nAssertionError'))

    def test_a_missing_host_command_is_recorded_as_error(self):
        r = base_records(); write_all(r)
        case = {"id": "TST-M0-001", "command": ["/nonexistent/nawah-tool"], "oracle": "o", "inputs": []}
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(project.cmd_test_host_case(case), 1)
        runs = sorted((TMP / "evidence").glob("*-host-test*")) or sorted(d for d in (TMP / "evidence").iterdir() if d.is_dir())
        self.assertEqual(json.loads((runs[-1] / "verdict.json").read_text())["verdict"], "ERROR")
        self.assertEqual(json.loads((TMP / "docs" / "tests.json").read_text())["records"][0]["verdict"], "ERROR")

    def test_valid_evidence_accepted_and_done_allowed(self):
        r = base_records(); write_all(r)
        ev = make_evidence(r, "TST-M0-001")
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [ev]
        w = r["work-items"][0]; w["status"] = "done"; w["status_history"] = ["planned", "active", "done"]; w["evidence_refs"] = [ev]
        write_all(r)
        self.assertEqual(project.validate_records(verbose=False), 0)

    def test_active_or_done_needs_done_dependencies(self):
        # §2.1: a work item becomes active only when its dependencies are done, and so can it
        # become done (arena review ع2: a done item with an active dependency passed).
        r = base_records(); write_all(r)
        ev = make_evidence(r, "TST-M0-001")
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [ev]
        w0 = r["work-items"][0]; w0["status"] = "active"; w0["status_history"] = ["planned", "active"]
        w1 = copy.deepcopy(w0); w1["id"] = "WP-01"; w1["depends_on"] = ["WP-00"]
        r["work-items"].append(w1)
        write_all(r)
        self.assertEqual(project.validate_records(verbose=False), 50)  # active, dependency active
        w1["status"] = "done"; w1["status_history"] = ["planned", "active", "done"]; w1["evidence_refs"] = [ev]
        write_all(r)
        self.assertEqual(project.validate_records(verbose=False), 50)  # done, dependency active
        w0["status"] = "done"; w0["status_history"] = ["planned", "active", "done"]; w0["evidence_refs"] = [ev]
        write_all(r)
        self.assertEqual(project.validate_records(verbose=False), 0)  # both done

    def test_stale_policy_warn_survives_strict(self):
        r = base_records(); write_all(r)
        ev = make_evidence(r, "TST-M0-001")
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [ev]; r["tests"][0]["stale_policy"] = "warn"
        write_all(r)
        (TMP / "docs" / "ENVIRONMENT.md").write_text("changed")
        with unittest.mock.patch.object(project, "STALE_WARN_TESTS", ("TST-M0-001",)):
            self.assertEqual(project.validate_records(verbose=False, strict=True), 0)

    def test_stale_policy_warn_is_refused_outside_the_named_gates(self):
        # DEC-029, WP-96 (PLAN-ANSWER.md:771): on 2026-11-14 the warn policy was put on
        # TST-M6-MUTANTS by a records edit alone, and a stale M6 verdict became a warning under
        # --strict. The policy is accepted only on the tests named in STALE_WARN_TESTS (the
        # gates verify does not run); on any other test it is an error, also without --strict,
        # and it never softens that test's stale verdict.
        r = base_records(); write_all(r)
        ev = make_evidence(r, "TST-M0-001")
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [ev]; r["tests"][0]["stale_policy"] = "warn"
        write_all(r)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = project.validate_records(verbose=True)
        self.assertEqual(rc, 50, out.getvalue())
        self.assertIn("tests/TST-M0-001", out.getvalue()); self.assertIn("stale_policy", out.getvalue())
        (TMP / "docs" / "ENVIRONMENT.md").write_text("changed")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            project.validate_records(verbose=True, strict=True)
        self.assertIn("inputs changed since verdict", "\n".join(l for l in out.getvalue().splitlines() if l.startswith("ERROR")),
                      "a refused warn policy must not soften the stale verdict")

    def test_the_records_keep_warn_to_the_four_older_gates(self):
        # The allowance itself: the four mutation gates verify does not run, and never the M6
        # gate, whose evidence verify produces in every run (DEC-029 option A). Changing this
        # set is a decision of the owner, not a records edit.
        self.assertEqual(tuple(project.STALE_WARN_TESTS), ("TST-M2-MUTANTS", "TST-M3-MUTANTS", "TST-M4-MUTANTS", "TST-M5-MUTANTS"))
        real = json.loads((REPO / "docs" / "tests.json").read_text(encoding="utf-8"))["records"]
        self.assertEqual(sorted(t["id"] for t in real if "stale_policy" in t), sorted(project.STALE_WARN_TESTS))

    # WP-182 (DEC-043 option A, the owner, 2026-11-27): `validate-records --gate`, the stage gate's
    # and the release candidate's check, is --strict without the STALE_WARN_TESTS exemption: a
    # stale verdict of any test is an error there, the four older mutation gates included, while
    # the per-push --strict keeps them warnings.
    def stale_records(self, test_id):
        fresh_evidence(); r = base_records()
        if test_id != "TST-M0-001":
            t = copy.deepcopy(r["tests"][0]); t["id"] = test_id; t["stale_policy"] = "warn"
            r["tests"].append(t)
        write_all(r)
        ev = make_imported_evidence(test_id)
        t = next(t for t in r["tests"] if t["id"] == test_id)
        t["verdict"] = "PASS"; t["evidence_refs"] = [ev]
        write_all(r)
        (TMP / "docs" / "ENVIRONMENT.md").write_text("changed")
        return ev

    @staticmethod
    def cli(*args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), checkpointed("--gate" in args):
            rc = project.main(["validate-records", *args])
        return rc, out.getvalue()

    def test_gate_mode_refuses_a_stale_verdict_of_an_older_mutation_gate(self):
        # Every test of STALE_WARN_TESTS, so a gate mode exempting one of the four still fails.
        self.assertEqual(len(project.STALE_WARN_TESTS), 4)
        for test_id in project.STALE_WARN_TESTS:
            with self.subTest(test_id=test_id):
                self.stale_older_gate_is_a_gate_error(test_id)

    def stale_older_gate_is_a_gate_error(self, test_id):
        ev = self.stale_records(test_id)
        rc, out = self.cli("--strict")
        self.assertEqual(rc, 0, out)
        self.assertTrue(any(l.startswith("WARN") and ev in l and "inputs changed since verdict" in l for l in out.splitlines()), out)
        self.assertTrue(out.splitlines()[-1].endswith("[strict]"), out)
        self.assertNotIn("[gate]", out.splitlines()[-1], out)
        rc, out = self.cli()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("[gate]", out.splitlines()[-1], out); self.assertNotIn("[strict]", out.splitlines()[-1], out)
        rc, out = self.cli("--gate")
        self.assertEqual(rc, 50, out)
        errors = [l for l in out.splitlines() if l.startswith("ERROR")]
        self.assertTrue(any(ev in l and "inputs changed since verdict" in l for l in errors),
                        f"the gate mode names the stale evidence of {test_id}'s run as an error:\n" + out)
        self.assertTrue(out.splitlines()[-1].endswith("[gate]"), out)

    def test_gate_mode_and_strict_refuse_a_stale_verdict_of_an_ordinary_test(self):
        ev = self.stale_records("TST-M0-001")
        for mode in ("--strict", "--gate"):
            rc, out = self.cli(mode)
            self.assertEqual(rc, 50, mode + "\n" + out)
            self.assertTrue(any(l.startswith("ERROR") and ev in l and "inputs changed since verdict" in l for l in out.splitlines()), mode + "\n" + out)

    def test_gate_mode_passes_with_nothing_stale(self):
        fresh_evidence(); r = base_records(); write_all(r)
        ev = make_imported_evidence("TST-M0-001")
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [ev]
        write_all(r)
        rc, out = self.cli("--gate")
        self.assertEqual(rc, 0, out)
        self.assertTrue(out.splitlines()[-1].endswith("[gate]"), out)
        self.assertEqual(self.cli("--strict")[1].splitlines()[-1], out.splitlines()[-1][:-len("[gate]")] + "[strict]")
        plain = self.cli()[1].splitlines()[-1]
        self.assertNotIn("[gate]", plain); self.assertNotIn("[strict]", plain)
        self.assertEqual(plain, out.splitlines()[-1][:-len(" [gate]")])

    def test_gate_mode_refuses_a_pass_without_import_json_as_strict_does(self):
        # WP-182 red team, round 2: the provenance check (ADR-0026: a 1.1.0 PASS not adopted
        # through the checked import) is everything --strict refuses, so --gate refuses it too.
        fresh_evidence(); r = base_records(); write_all(r)
        ev = make_evidence(r, "TST-M0-001")
        run_p = TMP / ev / "run.json"
        run = json.loads(run_p.read_text()); run["schema_version"] = "1.1.0"; run_p.write_text(json.dumps(run))
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [ev]
        write_all(r)
        with unittest.mock.patch.dict(os.environ, {"GITHUB_ACTIONS": ""}):
            rc, out = self.cli()
            self.assertEqual(rc, 0, out)
            self.assertTrue(any(l.startswith("WARN") and "without import.json" in l for l in out.splitlines()), out)
            for mode in (("--strict",), ("--gate",), ("--gate", "--strict")):
                rc, out = self.cli(*mode)
                self.assertEqual(rc, 50, f"{mode}\n{out}")
                self.assertTrue(any(l.startswith("ERROR") and ev in l and "without import.json" in l for l in out.splitlines()), f"{mode}\n{out}")

    def test_gate_mode_limit_a_needs_reevaluation_verdict_on_changed_inputs_is_no_error(self):
        # A stated limit of the gate mode, pinned as it is today (WP-182 red team): a verdict
        # recorded as NEEDS_REEVALUATION on evidence whose inputs changed is not reported stale,
        # under --strict nor under --gate. Whether such a verdict may stand at a stage gate is for
        # WP-62's procedure to decide; this package does not change it.
        fresh_evidence(); r = base_records(); write_all(r)
        ev = make_imported_evidence("TST-M0-001", verdict="NEEDS_REEVALUATION")
        r["tests"][0]["verdict"] = "NEEDS_REEVALUATION"; r["tests"][0]["evidence_refs"] = [ev]
        write_all(r)
        (TMP / "docs" / "ENVIRONMENT.md").write_text("changed")
        rc, out = self.cli("--gate")
        self.assertEqual(rc, 0, out)
        self.assertFalse([l for l in out.splitlines() if l.startswith("ERROR")], out)

    def test_gate_with_strict_is_the_gate(self):
        for test_id in ("TST-M2-MUTANTS", "TST-M0-001"):
            self.stale_records(test_id)
            self.assertEqual(self.cli("--gate", "--strict"), self.cli("--gate"), test_id)
            self.assertEqual(self.cli("--strict", "--gate"), self.cli("--gate"), test_id)

    # WP-184 (first part): the gate checks the completeness of the verdicts and the form of the
    # evidence, not staleness alone (the red team's experiments of 2026-11-28: b1, b2, i, i2, d).
    # b1, b2, i and i2's verdict are errors under --strict (so --gate) and warnings in the plain
    # mode: a new test is committed NOT_RUN before any suite gives it a verdict (commit
    # 9d7e3da862 added TST-M0-007 NOT_RUN under REQ-M0-006 with M0 passed), and a re-run
    # re-points a passed stage's gate refs to its new run, FAIL included (replace_evidence_ref).
    NOT_GIVEN = ("NOT_RUN", "FAIL", "NEEDS_REEVALUATION", "ERROR", "BLOCKED")  # the schema refuses any other string

    def second_test(self, r, verdict, req_names_it=True):
        t2 = copy.deepcopy(r["tests"][0]); t2.update(id="TST-M0-002", verdict=verdict, evidence_refs=[])
        r["tests"].append(t2)
        if req_names_it:
            r["requirements"][0]["test_ids"].append("TST-M0-002")
        return t2

    def passing_first_test(self, r):
        write_all(r)
        ev = make_imported_evidence("TST-M0-001")
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [ev]
        return ev

    def assert_modes(self, expect, error_line, modes=("--gate", "--strict", None)):
        for mode in modes:
            rc, out = self.cli(*([mode] if mode else []))
            self.assertEqual(rc, expect, f"{mode}\n{out}")
            if error_line:
                self.assertIn(error_line, out.splitlines(), f"{mode}\n{out}")
            else:
                self.assertFalse([l for l in out.splitlines() if l.startswith("ERROR")], f"{mode}\n{out}")

    def assert_strict_error_plain_warning(self, text):
        self.assert_modes(50, "ERROR " + text, modes=("--gate", "--strict"))
        rc, out = self.cli()
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN " + text, out.splitlines(), out)
        self.assertNotIn("ERROR " + text, out.splitlines(), out)

    def verified(self, r, ev):
        q = r["requirements"][0]; q["implementation_status"] = "verified_in_scope"; q["evidence_refs"] = [ev]

    def test_gate_refuses_a_verified_requirement_naming_a_not_run_test(self):
        # b1: TST-M0-002 is off every work item, but its verified_in_scope requirement names it.
        for verdict in self.NOT_GIVEN:
            with self.subTest(verdict=verdict):
                fresh_evidence(); r = base_records(); ev = self.passing_first_test(r)
                t2 = self.second_test(r, "N/A"); self.verified(r, ev)
                write_all(r)
                self.assert_modes(0, None)  # control: N/A is a verdict
                t2["verdict"] = verdict; write_all(r)
                self.assert_strict_error_plain_warning(f"requirements/REQ-M0-001: verified_in_scope but test TST-M0-002 verdict is {verdict}")

    def test_gate_refuses_a_not_run_test_naming_a_verified_requirement(self):
        # b2: the requirement no longer names TST-M0-002; the test still names it, as its second
        # requirement after a planned one.
        for verdict in self.NOT_GIVEN:
            with self.subTest(verdict=verdict):
                fresh_evidence(); r = base_records(); ev = self.passing_first_test(r)
                q2 = copy.deepcopy(r["requirements"][0]); q2["id"] = "REQ-M0-002"; r["requirements"].append(q2)
                t2 = self.second_test(r, "N/A", req_names_it=False); t2["requirement_ids"] = ["REQ-M0-002", "REQ-M0-001"]
                self.verified(r, ev)
                write_all(r)
                self.assert_modes(0, None)
                t2["verdict"] = verdict; write_all(r)
                self.assert_strict_error_plain_warning(f"tests/TST-M0-002: verdict {verdict} but it names REQ-M0-001, which is verified_in_scope")

    def test_gate_refuses_a_passed_stage_with_a_not_run_test_of_its_requirement(self):
        # i: a passed stage, its requirement still planned; both directions of the naming; the
        # passed stage is the second of two.
        for req_names_it in (True, False):
            for verdict in self.NOT_GIVEN:
                with self.subTest(req_names_it=req_names_it, verdict=verdict):
                    fresh_evidence(); r = base_records(); ev = self.passing_first_test(r)
                    t2 = self.second_test(r, "N/A", req_names_it=req_names_it)
                    first = copy.deepcopy(r["stages"][0]); first["id"] = "M1"; r["stages"].insert(0, first)
                    r["stages"][1]["gate_status"] = "passed"; r["stages"][1]["gate_evidence_refs"] = [ev]
                    write_all(r)
                    self.assert_modes(0, None)
                    t2["verdict"] = verdict; write_all(r)
                    self.assert_strict_error_plain_warning(f"stages/M0: passed but test TST-M0-002 of REQ-M0-001 verdict is {verdict}")

    def test_plain_mode_warns_of_a_new_not_run_test_of_a_verified_requirement_in_a_passed_stage(self):
        # A new test, NOT_RUN, added under a verified requirement of a passed stage (commit 9d7e3da862
        # added one under a planned requirement of the passed stage M0): verify's `validate-records (committed state)` step, plain mode, passes it
        # with warnings; --strict and --gate refuse it.
        fresh_evidence(); r = base_records(); ev = self.passing_first_test(r)
        self.second_test(r, "NOT_RUN"); self.verified(r, ev)
        r["stages"][0]["gate_status"] = "passed"; r["stages"][0]["gate_evidence_refs"] = [ev]
        write_all(r)
        lines = ("requirements/REQ-M0-001: verified_in_scope but test TST-M0-002 verdict is NOT_RUN",
                 "tests/TST-M0-002: verdict NOT_RUN but it names REQ-M0-001, which is verified_in_scope",
                 "stages/M0: passed but test TST-M0-002 of REQ-M0-001 verdict is NOT_RUN")
        rc, out = self.cli()
        self.assertEqual(rc, 0, out)
        for text in lines:
            self.assertIn("WARN " + text, out.splitlines(), out)
        for mode in ("--strict", "--gate"):
            rc, out = self.cli(mode)
            self.assertEqual(rc, 50, f"{mode}\n{out}")
            for text in lines:
                self.assertIn("ERROR " + text, out.splitlines(), f"{mode}\n{out}")

    def test_gate_refuses_a_passed_stage_citing_missing_evidence(self):
        # i2: every gate_evidence_refs entry gets the check a test's evidence ref gets (a missing
        # path is an error in every mode, as for any ref), and is a PASS run (--strict, --gate).
        fresh_evidence(); r = base_records(); ev = self.passing_first_test(r)
        r["stages"][0]["gate_status"] = "passed"; r["stages"][0]["gate_evidence_refs"] = [ev]
        write_all(r)
        self.assert_modes(0, None)
        r["stages"][0]["gate_evidence_refs"] = [ev, "evidence/does-not-exist"]; write_all(r)
        self.assert_modes(50, "ERROR stages/M0: evidence missing: evidence/does-not-exist")
        # a FAIL run no test cites (a run cited by a FAIL test would also be the case i)
        moved = TMP / make_imported_evidence("TST-M0-001", verdict="FAIL", name="20260102T000000Z-deadbeef-001")
        ev = self.passing_first_test(r)  # make_evidence reuses one directory name: write the PASS again
        r["stages"][0]["gate_evidence_refs"] = [ev, f"evidence/{moved.name}"]; write_all(r)
        self.assert_strict_error_plain_warning(f"stages/M0: gate evidence evidence/{moved.name} verdict is FAIL, not PASS")
        shutil.rmtree(moved)
        with self.subTest("a FAIL run a FAIL test of the open stage M1 cites"):
            # a ref some test already cites is checked with that test; its verdict still counts here
            fresh_evidence(); r = base_records(); ev = self.passing_first_test(r)
            r["stages"].append(dict(copy.deepcopy(r["stages"][0]), id="M1"))
            q1 = dict(copy.deepcopy(r["requirements"][0]), id="REQ-M1-001", stage="M1", test_ids=["TST-M1-001"])
            t1 = dict(copy.deepcopy(r["tests"][0]), id="TST-M1-001", requirement_ids=["REQ-M1-001"], verdict="FAIL")
            r["requirements"].append(q1); r["tests"].append(t1)
            moved = TMP / make_imported_evidence("TST-M1-001", verdict="FAIL", name="20260102T000000Z-deadbeef-001")
            ev = self.passing_first_test(r)
            t1["evidence_refs"] = [f"evidence/{moved.name}"]
            r["stages"][0]["gate_status"] = "passed"; r["stages"][0]["gate_evidence_refs"] = [ev]
            write_all(r)
            self.assert_modes(0, None)  # control: the stage cites the PASS run alone
            r["stages"][0]["gate_evidence_refs"] = [ev, f"evidence/{moved.name}"]; write_all(r)
            self.assert_strict_error_plain_warning(f"stages/M0: gate evidence evidence/{moved.name} verdict is FAIL, not PASS")
            shutil.rmtree(moved)

    def test_gate_refuses_a_plain_file_as_evidence(self):
        # d: under --gate alone (the real records hold one such ref, WP-05's jobs.json: the owner's
        # decision); --strict and the plain mode keep today's behaviour, exit 0.
        fresh_evidence(); r = base_records(); self.passing_first_test(r); write_all(r)
        self.assert_modes(0, None)  # control: a run directory
        (TMP / "evidence" / "note.txt").write_text("trust me\n")
        r["tests"][0]["evidence_refs"] = ["evidence/note.txt"]; write_all(r)
        self.assert_modes(50, "ERROR tests/TST-M0-001: evidence evidence/note.txt is a file, not a run directory", modes=("--gate",))
        self.assert_modes(0, None, modes=("--strict", None))
        (TMP / "evidence" / "note.txt").unlink()

    # WP-186 (the owner's answer of 2026-11-28): a done work item that names no test may cite a CI
    # jobs record, evidence/ci/<digits>/jobs.json (an object with conclusion, name and steps, its
    # conclusion success, each step success or skipped) beside a run.json whose id is <digits> and
    # whose conclusion is success. Any other state of such a file is an error under --gate naming
    # the first reason; --strict and the plain mode exit 0 as before. Two items, two steps.
    JOBS = ("evidence/ci/1/jobs.json", "evidence/ci/2/jobs.json")
    GOOD_STEPS = [{"name": "a", "conclusion": "success"}, {"name": "b", "conclusion": "success"}]

    def jobs_record(self, rel, jobs=None, run=None):
        """A CI jobs record at rel with run.json beside it; a str is written as it is, run=False writes none."""
        p = TMP / rel; p.parent.mkdir(parents=True, exist_ok=True)
        if jobs is None: jobs = {"conclusion": "success", "name": "verify", "steps": copy.deepcopy(self.GOOD_STEPS)}
        if run is None: run = {"id": int(p.parent.name) if p.parent.name.isdigit() else p.parent.name, "conclusion": "success"}
        p.write_text(jobs if isinstance(jobs, str) else json.dumps(jobs))
        if run is not False:
            (p.parent / "run.json").write_text(run if isinstance(run, str) else json.dumps(run))

    def two_items_citing_jobs(self, refs=JOBS, test_ids=((), ())):
        """WP-00 and WP-01 done, each citing its own ref; TST-M0-001 PASS on an imported run."""
        fresh_evidence(); r = base_records(); self.passing_first_test(r)
        w1 = copy.deepcopy(r["work-items"][0]); w1["id"] = "WP-01"; r["work-items"].append(w1)
        for w, ref, tids in zip(r["work-items"], refs, test_ids):
            w.update(status="done", status_history=["planned", "active", "done"], evidence_refs=[ref], test_ids=list(tids))
        for ref in refs:
            if ref.startswith("evidence/ci/") or ref.endswith("jobs.json") or ref.endswith("other.json"):
                self.jobs_record(ref)
        write_all(r)
        return r

    def refused(self, which, reason, rel=None):
        rel = rel or self.JOBS[which]
        self.assert_modes(50, f"ERROR work-items/WP-0{which}: evidence {rel}: CI jobs record refused: {reason}", modes=("--gate",))
        self.assert_modes(0, None, modes=("--strict", None))

    def test_gate_accepts_a_ci_jobs_record_of_an_item_naming_no_test(self):
        self.two_items_citing_jobs()
        self.assert_modes(0, None)
        # control: WP-184's plain file, cited by the second item, is still refused with today's line
        (TMP / "evidence" / "note.txt").write_text("trust me\n")
        self.two_items_citing_jobs(refs=(self.JOBS[0], "evidence/note.txt"))
        (TMP / "evidence" / "note.txt").write_text("trust me\n")
        self.assert_modes(50, "ERROR work-items/WP-01: evidence evidence/note.txt is a file, not a run directory", modes=("--gate",))
        self.assert_modes(0, None, modes=("--strict", None))

    def test_gate_refuses_a_ci_jobs_record_whose_conclusion_is_not_success(self):
        good = {"conclusion": "success", "name": "verify", "steps": self.GOOD_STEPS}
        for label, jobs, reason in (("failure", dict(good, conclusion="failure"), "conclusion is 'failure'"),
                                    ("cancelled", dict(good, conclusion="cancelled"), "conclusion is 'cancelled'"),
                                    ("neutral", dict(good, conclusion="neutral"), "conclusion is 'neutral'"),
                                    ("null", dict(good, conclusion=None), "conclusion is None"),
                                    ("absent", {"name": "verify", "steps": self.GOOD_STEPS}, "keys missing ['conclusion']"),
                                    ("name absent", {"conclusion": "success", "steps": self.GOOD_STEPS}, "keys missing ['name']"),
                                    ("name null", dict(good, name=None), "name is not a non-empty string"),
                                    ("name empty", dict(good, name=""), "name is not a non-empty string"),
                                    ("steps absent", {"conclusion": "success", "name": "verify"}, "keys missing ['steps']"),
                                    ("not an object", json.dumps([good]), "jobs.json is not a JSON object"),
                                    ("not JSON", "{conclusion: success", "jobs.json is not JSON")):
            for which in (0, 1):
                with self.subTest(label=label, item=which):
                    self.two_items_citing_jobs(); self.jobs_record(self.JOBS[which], jobs=jobs)
                    self.refused(which, reason)

    def test_gate_refuses_a_ci_jobs_record_with_a_step_not_passed(self):
        failed_second = [self.GOOD_STEPS[0], {"name": "b", "conclusion": "failure"}]
        second = lambda c: [self.GOOD_STEPS[0], {"name": "b", "conclusion": c}]
        skipped = {"name": "b", "conclusion": "skipped"}
        for label, steps, reason in (("a failed step", failed_second, "step 2 conclusion is 'failure'"),
                                     ("a failed first step", [{"name": "a", "conclusion": "failure"}, self.GOOD_STEPS[1]], "step 1 conclusion is 'failure'"),
                                     ("cancelled", second("cancelled"), "step 2 conclusion is 'cancelled'"),
                                     ("timed_out", second("timed_out"), "step 2 conclusion is 'timed_out'"),
                                     ("null", second(None), "step 2 conclusion is None"),
                                     ("every step skipped", [dict(skipped, name="a"), skipped], "no step succeeded"),
                                     ("empty", [], "steps is not a non-empty list"),
                                     ("not a list", {"a": "success"}, "steps is not a non-empty list"),
                                     ("not an object", [self.GOOD_STEPS[0], "success"], "step 2 conclusion is None")):
            for which in (0, 1):
                with self.subTest(label=label, item=which):
                    self.two_items_citing_jobs()
                    self.jobs_record(self.JOBS[which], jobs={"conclusion": "success", "name": "verify", "steps": steps})
                    self.refused(which, reason)
        # control: a skipped step beside a success (a job may end success over a step allowed to fail)
        self.two_items_citing_jobs()
        self.jobs_record(self.JOBS[1], jobs={"conclusion": "success", "name": "verify",
                                             "steps": [self.GOOD_STEPS[0], {"name": "b", "conclusion": "skipped"}]})
        self.assert_modes(0, None)

    def test_gate_refuses_a_ci_jobs_record_whose_run_json_differs(self):
        for label, run, reason in (("missing", False, "run.json missing"),
                                   ("another id", None, "run.json id {other} is not the run of its path ({own})"),
                                   ("failure", "failure", "run.json conclusion is 'failure'"),
                                   ("id a string", {"id": "{own}"}, "run.json id '{own}' is not an integer"),
                                   ("id a float", {"id": "float"}, "run.json id {own}.0 is not an integer"),
                                   ("id true", {"id": True}, "run.json id True is not an integer"),
                                   ("not JSON", "{id: 1", "run.json is not JSON"),
                                   ("not an object", "[1]", "run.json is not a JSON object")):
            for which in (0, 1):
                with self.subTest(label=label, item=which):
                    own, other = which + 1, 2 - which
                    self.two_items_citing_jobs()
                    p = TMP / self.JOBS[which]
                    if run is False:
                        (p.parent / "run.json").unlink()
                    elif label == "another id":
                        (p.parent / "run.json").write_text(json.dumps({"id": other, "conclusion": "success"}))
                    elif run == "failure":
                        (p.parent / "run.json").write_text(json.dumps({"id": own, "conclusion": "failure"}))
                    elif isinstance(run, dict):
                        rid = {"{own}": str(own), "float": float(own)}.get(run["id"], run["id"])
                        (p.parent / "run.json").write_text(json.dumps({"id": rid, "conclusion": "success"}))
                    else:
                        (p.parent / "run.json").write_text(run)
                    self.refused(which, reason.format(own=own, other=other))

    def test_a_ci_jobs_record_path_has_ascii_digits_alone(self):
        # Arabic-Indic digits (\d matches them) are no run id. The work-items schema refuses such a
        # ref before the evidence check in every mode, so the pattern is pinned directly, then the
        # record through the command, its run.json id the same string.
        arabic = "evidence/ci/\u0661\u0662/jobs.json"
        self.assertIsNone(project.CI_JOBS_RE.fullmatch(arabic))
        self.assertIsNotNone(project.CI_JOBS_RE.fullmatch("evidence/ci/0123456789/jobs.json"))
        self.two_items_citing_jobs(refs=(self.JOBS[0], arabic))
        (TMP / arabic).parent.joinpath("run.json").write_text(json.dumps({"id": "\u0661\u0662", "conclusion": "success"}))
        for mode in ("--gate", "--strict", None):
            rc, out = self.cli(*([mode] if mode else []))
            self.assertEqual(rc, 50, out)
            self.assertFalse([l for l in out.splitlines() if "CI jobs record" in l], out)
            self.assertIn("ERROR work-items: schema: records/1/evidence_refs/0: ", out)
        shutil.rmtree(TMP / "evidence" / "ci", True)  # a later case reads every entry under evidence/

    def test_gate_refuses_a_ci_jobs_record_whose_path_has_a_leading_zero(self):
        # evidence/ci/007/jobs.json beside a run.json whose id is 7: the path's digits are not the id's.
        rel = "evidence/ci/007/jobs.json"
        self.two_items_citing_jobs(refs=(self.JOBS[0], rel))
        self.refused(1, "run.json id 7 is not the run of its path (007)", rel=rel)

    def test_gate_refuses_a_ci_jobs_record_that_cannot_be_read(self):
        # The tests run as root, who reads any file whatever its mode, and a FIFO or a directory is no
        # file (`missing`): the read is made to fail by patching Path.read_text for that one path.
        real = Path.read_text
        for which in (0, 1):
            for name in ("jobs.json", "run.json"):
                with self.subTest(item=which, file=name):
                    self.two_items_citing_jobs()
                    target = os.path.realpath(TMP / self.JOBS[which].replace("jobs.json", name))
                    def read_text(path, *a, **k):
                        if os.path.realpath(path) == target:
                            raise PermissionError(13, "Permission denied", str(path))
                        return real(path, *a, **k)
                    with unittest.mock.patch.object(Path, "read_text", read_text):
                        self.refused(which, f"{name} unreadable")

    def test_gate_refuses_a_ci_jobs_record_behind_a_symbolic_link(self):
        # Each link points at a well-formed record of the same run elsewhere (evidence/alt/<n>), so
        # only the link refuses it; the run.json beside the cited path says failure where it is a file.
        for which in (0, 1):
            for what in ("run directory", "jobs.json", "run.json"):
                with self.subTest(item=which, link=what):
                    own = which + 1
                    self.two_items_citing_jobs()
                    alt = TMP / "evidence" / "alt" / str(own)
                    self.jobs_record(f"evidence/alt/{own}/jobs.json")
                    cited = TMP / self.JOBS[which]
                    if what == "run directory":
                        shutil.rmtree(cited.parent); cited.parent.symlink_to(alt, target_is_directory=True)
                    elif what == "jobs.json":
                        cited.unlink(); cited.symlink_to(alt / "jobs.json")
                        (cited.parent / "run.json").write_text(json.dumps({"id": own, "conclusion": "failure"}))
                    else:
                        (cited.parent / "run.json").unlink(); (cited.parent / "run.json").symlink_to(alt / "run.json")
                    self.refused(which, f"{what} is a symbolic link")

    def test_gate_keeps_the_plain_file_line_for_a_path_that_is_no_ci_jobs_record(self):
        for rel in ("evidence/x/1/jobs.json", "evidence/ci/abc/jobs.json", "evidence/ci/1/other.json", "evidence/ci/1/sub/jobs.json",
                    "evidence/ci/2/jobs.json.bak"):  # the last a well-formed record under a longer name
            with self.subTest(rel=rel):
                self.two_items_citing_jobs(refs=(self.JOBS[0], rel))
                self.assert_modes(50, f"ERROR work-items/WP-01: evidence {rel} is a file, not a run directory", modes=("--gate",))
                self.assert_modes(0, None, modes=("--strict", None))
                shutil.rmtree(TMP / "evidence" / "x", True); shutil.rmtree(TMP / "evidence" / "ci", True)

    def test_gate_refuses_a_ci_jobs_record_of_an_item_naming_a_test(self):
        # A jobs record carries no test id, verdict or digests: it cannot stand for a named test.
        for which in (0, 1):
            with self.subTest(item=which):
                tids = [(), ()]; tids[which] = ("TST-M0-001",)
                self.two_items_citing_jobs(test_ids=tids)
                self.assert_modes(50, f"ERROR work-items/WP-0{which}: evidence {self.JOBS[which]} is a file, not a run directory", modes=("--gate",))
                self.assert_modes(0, None, modes=("--strict", None))
        # control: the same records with test_ids empty
        self.two_items_citing_jobs()
        self.assert_modes(0, None)

    def test_gate_refuses_a_ci_jobs_record_cited_by_a_test_a_requirement_or_a_stage(self):
        for kind in ("tests", "requirements", "stages"):
            with self.subTest(kind=kind):
                r = self.two_items_citing_jobs()
                rec = r[kind][0]
                if kind == "stages":
                    rec.update(gate_status="passed", gate_evidence_refs=[self.JOBS[0]])
                else:
                    rec["evidence_refs"] = rec["evidence_refs"] + [self.JOBS[0]]
                write_all(r)
                rc, out = self.cli("--gate")
                self.assertEqual(rc, 50, out)
                self.assertIn(f"ERROR {kind}/{rec['id']}: evidence {self.JOBS[0]} is a file, not a run directory", out.splitlines(), out)

    # WP-185 (second part of WP-184): the provenance and the freshness of the evidence and where
    # the state file stands; each check an error under --gate alone, --strict and the plain mode
    # as before. Two instances wherever a check loops, so that a check of the first alone fails.
    A1, A2 = "20260102T000000Z-aaaaaaaa-001", "20260102T000000Z-bbbbbbbb-001"

    def two_passing_tests(self):
        """TST-M0-001 and TST-M0-002, both PASS, each on its own imported run (A1, A2)."""
        fresh_evidence(); r = base_records(); write_all(r)
        t2 = self.second_test(r, "PASS")
        for t, name in ((r["tests"][0], self.A1), (t2, self.A2)):
            t["verdict"] = "PASS"; t["evidence_refs"] = [make_imported_evidence(t["id"], name=name)]
        write_all(r)
        return r

    def test_gate_refuses_a_cited_1_0_0_run_without_import_json(self):
        # c: a cited run of schema 1.0.0 with no receipt; --strict and the plain mode keep the one
        # aggregated warning they give today.
        legacy_warn = "WARN evidence: {} run(s) at evidence-run 1.0.0 without import.json (imported before ADR-0026; provenance not verifiable)"
        for which in ((0,), (1,), (0, 1)):
            with self.subTest(legacy=which):
                r = self.two_passing_tests()
                self.assert_modes(0, None)  # control: both runs imported
                for i in which:
                    as_legacy_run(r["tests"][i]["evidence_refs"][0])
                lines = [f"ERROR tests/TST-M0-00{i + 1}: evidence {r['tests'][i]['evidence_refs'][0]}: a 1.0.0 run without import.json (provenance not verifiable)"
                         for i in (0, 1)]
                rc, out = self.cli("--gate")
                self.assertEqual(rc, 50, out)
                for i in (0, 1):
                    (self.assertIn if i in which else self.assertNotIn)(lines[i], out.splitlines(), out)
                for mode in ("--strict", None):
                    rc, out = self.cli(*([mode] if mode else []))
                    self.assertEqual(rc, 0, f"{mode}\n{out}")
                    self.assertIn(legacy_warn.format(len(which)), out.splitlines(), f"{mode}\n{out}")
                    self.assertFalse([l for l in out.splitlines() if l.startswith("ERROR")], f"{mode}\n{out}")

    def test_gate_refuses_a_cited_pass_beside_a_newer_run_of_its_test(self):
        # e: a newer run of the same test under evidence/ (by the run id's order), whatever its
        # verdict; an older run no test cites is no error. Two tests, each with its newer run.
        for newer in ("FAIL", "PASS"):
            with self.subTest(newer=newer):
                r = self.two_passing_tests()
                make_imported_evidence("TST-M0-001", verdict="FAIL", name="20260101T000000Z-cccccccc-001")
                make_imported_evidence("TST-M0-002", verdict="FAIL", name="20260101T000000Z-dddddddd-001")
                self.assert_modes(0, None)  # control: the older uncited runs are no error
                lines = []
                for t, name in ((r["tests"][0], "20260103T000000Z-eeeeeeee-001"), (r["tests"][1], "20260103T000000Z-ffffffff-001")):
                    make_imported_evidence(t["id"], verdict=newer, name=name)
                    lines.append(f"ERROR tests/{t['id']}: cites {t['evidence_refs'][0]} but a newer run evidence/{name} (verdict {newer}) exists")
                rc, out = self.cli("--gate")
                self.assertEqual(rc, 50, out)
                for line in lines:
                    self.assertIn(line, out.splitlines(), out)
                self.assert_modes(0, None, modes=("--strict", None))
        with self.subTest("a test citing two runs of itself: the newest cited one is compared"):
            r = self.two_passing_tests()
            r["tests"][0]["evidence_refs"].insert(0, make_imported_evidence("TST-M0-001", name="20260101T000000Z-cccccccc-001"))
            write_all(r)
            self.assert_modes(0, None)  # control: it cites an older run and its newest
            make_imported_evidence("TST-M0-001", verdict="FAIL", name="20260103T000000Z-eeeeeeee-001")
            rc, out = self.cli("--gate")
            self.assertEqual(rc, 50, out)
            self.assertEqual([l for l in out.splitlines() if l.startswith("ERROR")],
                             [f"ERROR tests/TST-M0-001: cites evidence/{self.A1} but a newer run evidence/20260103T000000Z-eeeeeeee-001 (verdict FAIL) exists"], out)
            self.assert_modes(0, None, modes=("--strict", None))
        with self.subTest("a cited ref whose name is not of the run id's form (the red team's N11)"):
            r = self.two_passing_tests()
            make_imported_evidence("TST-M0-001", verdict="FAIL", name="20260109T000000Z-12345678-001")
            shutil.copytree(TMP / "evidence" / self.A1, TMP / "evidence" / "zz-manual")
            r["tests"][0]["evidence_refs"] = [f"evidence/{self.A1}", "evidence/zz-manual"]; write_all(r)
            rc, out = self.cli("--gate")
            self.assertEqual(rc, 50, out)
            for line in ("ERROR tests/TST-M0-001: evidence evidence/zz-manual: not a run directory name (the gate cannot order it)",
                         f"ERROR tests/TST-M0-001: cites evidence/{self.A1} but a newer run evidence/20260109T000000Z-12345678-001 (verdict FAIL) exists"):
                self.assertIn(line, out.splitlines(), out)
            self.assert_modes(0, None, modes=("--strict", None))
        with self.subTest("a newer run named with a job slot"):
            r = self.two_passing_tests()
            make_imported_evidence("TST-M0-001", verdict="FAIL", name="20260103T000000Z-eeeeeeee-001-a")
            rc, out = self.cli("--gate")
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR tests/TST-M0-001: cites evidence/{self.A1} but a newer run evidence/20260103T000000Z-eeeeeeee-001-a (verdict FAIL) exists", out.splitlines(), out)
            self.assert_modes(0, None, modes=("--strict", None))
        for broken in ("missing", "unreadable", "no test_id", "a plain file"):
            with self.subTest(verdict_json=broken):
                # a run directory the gate cannot order hides a newer run of any test
                r = self.two_passing_tests()
                (TMP / "evidence" / "notes").mkdir(); (TMP / "evidence" / "notes" / "n.txt").write_text("n")
                self.assert_modes(0, None)  # control: a directory not of the run id's form is not a run
                d = TMP / "evidence" / "20260103T000000Z-eeeeeeee-001"
                (TMP / make_imported_evidence("TST-M0-001", verdict="FAIL", name=d.name) / "verdict.json").unlink()
                if broken == "unreadable":
                    (d / "verdict.json").write_text("{not json")
                if broken == "no test_id":
                    (d / "verdict.json").write_text('{"verdict": "FAIL"}')
                if broken == "a plain file":
                    # the runner never writes a file of a run's name: it is refused like a run it cannot read
                    shutil.rmtree(d); d.write_text("x")
                rc, out = self.cli("--gate")
                self.assertEqual(rc, 50, out)
                self.assertIn(f"ERROR evidence/{d.name}: verdict.json missing or unreadable (the gate cannot order this run)", out.splitlines(), out)
                self.assert_modes(0, None, modes=("--strict", None))

    def state_repo(self, *later):
        """A scratch git repository at TMP: commit 1 the records, commit 2 the state file at commit
        1 (as a checkpoint writes HEAD before its own commit), then one commit per entry of `later`
        (paths -> text). Returns commit 1."""
        self.addCleanup(shutil.rmtree, TMP / ".git", True)
        self.addCleanup(lambda: [p.unlink() for p in (TMP / "docs" / "project-state.json",) if p.exists()])
        if (TMP / ".git").exists(): shutil.rmtree(TMP / ".git")
        r = self.two_passing_tests(); policy("5. **الترتيب:** WP-00."); state_file()
        git_in_tmp("init", "-q"); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records")
        first = git_in_tmp("rev-parse", "HEAD")
        pos = project.derive_position(r["work-items"], r["requirements"], project.read_plan_order())
        state_file(current_task=pos["current_task"], next_action=pos["next_action"], source_revision=first)
        git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "checkpoint")
        for change in later:
            for path, text in change.items():
                (TMP / path).parent.mkdir(parents=True, exist_ok=True); (TMP / path).write_text(text() if callable(text) else text)
                if not path.startswith(("docs/", "evidence/")):
                    self.addCleanup(lambda p=TMP / path: p.unlink() if p.is_file() else None)
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "later")
        return first

    def test_gate_refuses_a_state_file_behind_head_by_a_code_change(self):
        # f: source_revision an ancestor of HEAD, and between the two only evidence/** and the
        # record files by name (docs/<n>.json, n of RECORD_FILES and SINGLE_FILES) may change; a revision git does not know is refused (fail closed); an
        # uncommitted change is held to the same list. --strict and plain: exit 0, as today.
        def reformatted(name):  # a record file rewritten, its records unchanged; read when the commit is made
            return lambda: json.dumps(json.loads((TMP / "docs" / name).read_text()), indent=3)
        def no_error_but_gate(expect_gate, line):
            rc, out = self.cli("--gate")
            self.assertEqual(rc, expect_gate, out)
            if line:
                self.assertIn(line, out.splitlines(), out)
            else:
                self.assertFalse([l for l in out.splitlines() if l.startswith("ERROR")], out)
            self.assert_modes(0, None, modes=("--strict", None))
        with self.subTest("control: the state file's commit and a later commit of records and evidence alone"):
            first = self.state_repo()
            no_error_but_gate(0, None)
            first = self.state_repo({"docs/tests.json": reformatted("tests.json")}, {"evidence/notes/n.txt": "n", "docs/stages.json": reformatted("stages.json")})
            no_error_but_gate(0, None)
            # the record files by name: docs/<n>.json for the validator's RECORD_FILES and SINGLE_FILES
            self.state_repo({"docs/hardware.json": json.dumps({"schema_version": SV, "records": []}),
                             "docs/automation.json": (REPO / "docs" / "automation.json").read_text(encoding="utf-8")})
            no_error_but_gate(0, None)
        for code in ("tools/x.py", "docs/PLAN.md", "docs/schemas/extra.json", "README.md", "docs/history-rebase-map.json", "docs/other.json",
                     "evidence.py", "evidencex/a.txt"):
            with self.subTest(code=code):
                # the commit's first path is a record file, so a check of the first path alone passes it
                first = self.state_repo({"docs/tests.json": reformatted("tests.json"), "evidence/notes/n.txt": "n", code: "x"})
                head = git_in_tmp("rev-parse", "HEAD")
                no_error_but_gate(50, f"ERROR project-state: source_revision {first[:8]} is behind HEAD {head[:8]} by a change outside evidence/ and the record files: {code}")
        with self.subTest("a revision git does not know"):
            self.state_repo()
            st = json.loads((TMP / "docs" / "project-state.json").read_text())
            state_file(**{**st, "source_revision": "0123456789" * 4})
            no_error_but_gate(50, "ERROR project-state: source_revision 01234567 is not a commit this repository holds (a shallow clone?): the gate fails closed")
        with self.subTest("a commit that is not an ancestor of HEAD"):
            first = self.state_repo({"tools/y.py": "y"})
            side = git_in_tmp("rev-parse", "HEAD"); git_in_tmp("reset", "-q", "--hard", "HEAD~1")
            st = json.loads((TMP / "docs" / "project-state.json").read_text())
            state_file(**{**st, "source_revision": side})
            head = git_in_tmp("rev-parse", "HEAD")
            no_error_but_gate(50, f"ERROR project-state: source_revision {side[:8]} is not an ancestor of HEAD {head[:8]}")
        with self.subTest("an uncommitted change"):
            self.state_repo()
            (TMP / "docs" / "tests.json").write_text(reformatted("tests.json")())
            no_error_but_gate(0, None)  # a record file being edited is what the validator reads
            (TMP / "tools").mkdir(exist_ok=True); (TMP / "tools" / "z.py").write_text("z")
            self.addCleanup(shutil.rmtree, TMP / "tools", True)
            no_error_but_gate(50, "ERROR project-state: an uncommitted change outside evidence/ and the record files: tools/z.py (the gate checks a committed state)")
        def code_in_first_commit(path):
            (TMP / path).parent.mkdir(parents=True, exist_ok=True); (TMP / path).write_text("x")
            self.addCleanup(lambda p=TMP / path: p.unlink() if p.is_file() else None)
        with self.subTest("a staged rename of a code path into evidence/"):
            code_in_first_commit("tools/x.py"); self.state_repo()
            git_in_tmp("mv", "tools/x.py", "evidence/x.py")
            no_error_but_gate(50, "ERROR project-state: an uncommitted change outside evidence/ and the record files: tools/x.py (the gate checks a committed state)")
        with self.subTest("a committed rename of a code path into evidence/"):
            code_in_first_commit("tools/x.py"); first = self.state_repo()
            git_in_tmp("mv", "tools/x.py", "evidence/x.py"); git_in_tmp("commit", "-q", "-m", "rename")
            head = git_in_tmp("rev-parse", "HEAD")
            no_error_but_gate(50, f"ERROR project-state: source_revision {first[:8]} is behind HEAD {head[:8]} by a change outside evidence/ and the record files: tools/x.py")
        with self.subTest("a tracked file under state/, committed and uncommitted alike"):
            code_in_first_commit("state/s.json"); first = self.state_repo()
            (TMP / "state" / "s.json").write_text("y")
            no_error_but_gate(50, "ERROR project-state: an uncommitted change outside evidence/ and the record files: state/s.json (the gate checks a committed state)")
            git_in_tmp("commit", "-q", "-am", "state")
            head = git_in_tmp("rev-parse", "HEAD")
            no_error_but_gate(50, f"ERROR project-state: source_revision {first[:8]} is behind HEAD {head[:8]} by a change outside evidence/ and the record files: state/s.json")
        for how in ("uncommitted", "in a commit"):
            with self.subTest(state_file_deleted=how):
                self.state_repo()
                if how == "uncommitted":
                    (TMP / "docs" / "project-state.json").unlink()
                else:
                    git_in_tmp("rm", "-q", "docs/project-state.json"); git_in_tmp("commit", "-q", "-m", "no state")
                no_error_but_gate(50, "ERROR project-state: docs/project-state.json is missing: the gate stands on a checkpoint")
        with self.subTest("git status fails (a corrupt index)"):
            self.state_repo()
            (TMP / ".git" / "index").write_bytes(b"not an index")
            no_error_but_gate(50, "ERROR project-state: git status failed: the gate fails closed")
        with self.subTest("git diff fails (HEAD's tree object lost, the red team's third round)"):
            self.state_repo({"tools/x.py": "code"})
            tree = git_in_tmp("rev-parse", "HEAD^{tree}")
            (TMP / ".git" / "objects" / tree[:2] / tree[2:]).unlink()
            rc, out = self.cli("--gate")
            self.assertEqual(rc, 50, out)
            self.assertIn("ERROR project-state: git diff failed: the gate fails closed", out.splitlines(), out)
            self.assert_modes(0, None, modes=("--strict", None))  # neither runs git diff: as before
        with self.subTest("a new file in a new untracked directory, named by its full path"):
            self.state_repo()
            (TMP / "newdir").mkdir(); (TMP / "newdir" / "a.py").write_text("a")
            self.addCleanup(shutil.rmtree, TMP / "newdir", True)
            no_error_but_gate(50, "ERROR project-state: an uncommitted change outside evidence/ and the record files: newdir/a.py (the gate checks a committed state)")
        for name in ("HEAD", "side"):
            with self.subTest(source_revision=name):
                # a name, not a commit id: it would move with the tree it is to vouch for
                self.state_repo(); git_in_tmp("branch", "side")
                st = json.loads((TMP / "docs" / "project-state.json").read_text())
                state_file(**{**st, "source_revision": name})
                no_error_but_gate(50, f"ERROR project-state: source_revision {name[:8]} is not a commit this repository holds (a shallow clone?): the gate fails closed")

    def two_passed_stages(self, stale_in):
        """Stages M0 and M1 passed; the one named `stale_in` cites, as its second gate ref, the run
        the caller then makes wrong; the other cites both tests' current runs."""
        r = self.two_passing_tests()
        r["stages"].append(dict(copy.deepcopy(r["stages"][0]), id="M1"))
        for s in r["stages"]:
            s["gate_status"] = "passed"; s["gate_evidence_refs"] = [r["tests"][0]["evidence_refs"][0], r["tests"][1]["evidence_refs"][0]]
        write_all(r)
        self.assert_modes(0, None)  # control
        return r, next(s for s in r["stages"] if s["id"] == stale_in)

    def test_gate_refuses_a_gate_evidence_run_its_test_no_longer_cites(self):
        # i2b: a re-run moved TST-M0-002 to a new run; one of the two passed stages still cites the old.
        for stale_in in ("M0", "M1"):
            with self.subTest(stale_in=stale_in):
                r, s = self.two_passed_stages(stale_in)
                old = r["tests"][1]["evidence_refs"][0]
                new = make_imported_evidence("TST-M0-002", name="20260103T000000Z-bbbbbbbb-001")
                r["tests"][1]["evidence_refs"] = [new]
                for x in r["stages"]:
                    if x is not s: x["gate_evidence_refs"][1] = new
                write_all(r)
                rc, out = self.cli("--gate")
                self.assertEqual(rc, 50, out)
                errors = [l for l in out.splitlines() if l.startswith("ERROR")]
                self.assertEqual(errors, [f"ERROR stages/{stale_in}: gate evidence {old} is a run of TST-M0-002, which that test's record no longer cites"], out)
                self.assert_modes(0, None, modes=("--strict", None))
        with self.subTest("a gate ref written with a trailing slash is the ref its test cites"):
            r, s = self.two_passed_stages("M1")
            s["gate_evidence_refs"][1] += "/"; write_all(r)
            self.assert_modes(0, None)

    def test_gate_refuses_a_gate_evidence_run_of_a_test_the_records_do_not_hold(self):
        # j: a gate ref's run is of a test docs/tests.json does not hold (a run of another stage's
        # test is no error: M3, M4 and M5 cite such runs on the real records).
        for stale_in in ("M0", "M1"):
            with self.subTest(stale_in=stale_in):
                r, s = self.two_passed_stages(stale_in)
                gone = make_imported_evidence("TST-M9-GONE", name="20260103T000000Z-99999999-001")
                s["gate_evidence_refs"][1] = gone
                write_all(r)
                rc, out = self.cli("--gate")
                self.assertEqual(rc, 50, out)
                errors = [l for l in out.splitlines() if l.startswith("ERROR")]
                self.assertEqual(errors, [f"ERROR stages/{stale_in}: gate evidence {gone} is a run of TST-M9-GONE, a test the records do not hold"], out)
                self.assert_modes(0, None, modes=("--strict", None))
        with self.subTest("a gate ref whose verdict.json names no test"):
            r, s = self.two_passed_stages("M1")
            bare = make_imported_evidence("TST-M0-002", name="20260103T000000Z-99999999-001")
            v = json.loads((TMP / bare / "verdict.json").read_text()); del v["test_id"]; (TMP / bare / "verdict.json").write_text(json.dumps(v))
            s["gate_evidence_refs"][1] = bare; write_all(r)
            rc, out = self.cli("--gate")
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR stages/M1: gate evidence {bare} is a run with no test_id", out.splitlines(), out)
            for mode in ("--strict", None):  # its verdict.json fails the evidence schema in every mode, as before
                rc, out = self.cli(*([mode] if mode else []))
                self.assertEqual(rc, 50, f"{mode}\n{out}")
                self.assertFalse([l for l in out.splitlines() if "no test_id" in l], f"{mode}\n{out}")

    def test_stale_input_requires_reevaluation(self):
        r = base_records(); write_all(r)
        ev = make_evidence(r, "TST-M0-001")
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [ev]
        write_all(r)
        (TMP / "docs" / "ENVIRONMENT.md").write_text("changed")
        self.assertEqual(project.validate_records(verbose=False), 0)
        self.assertEqual(project.validate_records(verbose=False, strict=True), 50)

    def test_pass_with_planned_oracle_is_rejected(self):
        # A passing test's oracle must say what it checks, not what was planned.
        r = base_records(); write_all(r)
        ev = make_evidence(r, "TST-M0-001")
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [ev]
        r["tests"][0]["oracle"] = "planned (WP-00): exit 0 and five more checks"
        write_all(r)
        self.assertEqual(project.validate_records(verbose=False), 50)
        r["tests"][0]["oracle"] = "exit 0"
        write_all(r)
        self.assertEqual(project.validate_records(verbose=False), 0)

    def test_done_work_item_cannot_promise_a_newer_contract(self):
        r = base_records(); write_all(r)
        ev = make_evidence(r, "TST-M0-001")
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [ev]
        w = r["work-items"][0]; w["status"] = "done"; w["status_history"] = ["planned", "active", "done"]; w["evidence_refs"] = [ev]
        w["actions"] = ["x.md v1.1: one more request"]

        def write_with_contract(version):
            write_all(r)  # recreates docs/, so the contract is written after it
            contracts = TMP / "docs" / "contracts"; contracts.mkdir(exist_ok=True)
            (contracts / "x.md").write_text(f"# عقد x — الإصدار {version} (WP-00)\n", encoding="utf-8")

        write_with_contract("1")
        self.assertEqual(project.validate_records(verbose=False), 50)       # done, contract still v1
        w["status"] = "active"; w["status_history"] = ["planned", "active"]; w["evidence_refs"] = []
        write_with_contract("1")
        self.assertEqual(project.validate_records(verbose=False), 0)        # active: a warning only
        w["status"] = "done"; w["status_history"] = ["planned", "active", "done"]; w["evidence_refs"] = [ev]
        write_with_contract("1.1")
        self.assertEqual(project.validate_records(verbose=False), 0)        # the promised version exists

    def test_requirement_evidence_its_test_dropped_is_rejected(self):
        # CI run 39196967624: the test was reset (NOT_RUN, no evidence) but its requirement kept
        # citing the old run, which went stale and failed --strict after every suite had passed.
        r = base_records(); write_all(r)
        ev = make_evidence(r, "TST-M0-001")
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [ev]
        r["requirements"][0]["evidence_refs"] = [ev]
        write_all(r)
        self.assertEqual(project.validate_records(verbose=False), 0)
        r["tests"][0]["verdict"] = "NOT_RUN"; r["tests"][0]["evidence_refs"] = []
        write_all(r)
        self.assertEqual(project.validate_records(verbose=False), 50)
        r["requirements"][0]["evidence_refs"] = []
        write_all(r)
        self.assertEqual(project.validate_records(verbose=False), 0)

    def test_a_new_run_repoints_every_older_run_of_the_same_test(self):
        # CI run 40213361352: every suite passed, then --strict failed with 71 errors. Done work
        # items still cited runs of 2026-10-23 that were not their test's latest run when the new
        # verdict arrived, so attach_evidence (which re-pointed only the immediately previous
        # run) left them on stale evidence forever.
        r = base_records(); write_all(r)

        def run_named(name):
            d = TMP / "evidence" / name
            if d.exists(): shutil.rmtree(d)
            (TMP / make_evidence(r, "TST-M0-001")).rename(d)
            for f in ("run.json", "verdict.json"):
                j = json.loads((d / f).read_text()); j["run_id"] = name; (d / f).write_text(json.dumps(j))
            return f"evidence/{name}"

        oldest, previous = run_named("20260101T000000Z-aaaaaaaa-001"), run_named("20260102T000000Z-bbbbbbbb-001")
        other = run_named("20260102T000000Z-cccccccc-001")
        v = json.loads((TMP / other / "verdict.json").read_text()); v["test_id"] = "TST-M0-002"
        (TMP / other / "verdict.json").write_text(json.dumps(v))
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [previous]
        w = r["work-items"][0]; w["status"] = "done"; w["status_history"] = ["planned", "active", "done"]
        w["evidence_refs"] = [oldest, previous, other, "docs/ENVIRONMENT.md"]
        write_all(r)
        newest = run_named("20260103T000000Z-dddddddd-001")
        project.attach_evidence("TST-M0-001", newest.split("/", 1)[1], "PASS")
        refs = json.loads((TMP / "docs" / "work-items.json").read_text())["records"][0]["evidence_refs"]
        # both older runs of this test become the newest, once; another test's run and a plain
        # file ref are left alone
        self.assertEqual(refs, [newest, other, "docs/ENVIRONMENT.md"])
        self.assertEqual(json.loads((TMP / "docs" / "tests.json").read_text())["records"][0]["evidence_refs"], [newest])

    def test_two_runners_in_the_same_second_get_distinct_run_ids(self):
        # WP-81: three verify jobs build the same revision; two of them starting a run in the same
        # second wrote the same <stamp>-<rev>-001 and their evidence collided when merged. The
        # job slot (NAWAH_RUN_SLOT) is appended to the id; the schemas still accept it.
        from unittest import mock
        fixed = project.datetime.datetime(2026, 1, 1, tzinfo=project.datetime.timezone.utc)
        saved_scratch, saved_slot = project.SCRATCH, os.environ.get("NAWAH_RUN_SLOT")
        ids = []
        try:
            with mock.patch.object(project, "datetime") as dt:
                dt.datetime.now.return_value = fixed
                for slot in ("a", "b"):
                    project.SCRATCH = TMP / f"runner-{slot}"
                    if project.SCRATCH.exists(): shutil.rmtree(project.SCRATCH)
                    os.environ["NAWAH_RUN_SLOT"] = slot
                    rid, d = project.new_run_dir("unit")
                    self.assertTrue(d.is_dir()); self.assertEqual(d.name, rid)
                    ids.append(rid)
                for bad in ("A", "a/b", "..", "a b", "ab"):
                    os.environ["NAWAH_RUN_SLOT"] = bad
                    with self.assertRaises(ValueError, msg=bad):
                        project.new_run_dir("unit")
                os.environ.pop("NAWAH_RUN_SLOT")
                rid, _ = project.new_run_dir("unit")
                self.assertTrue(rid.endswith("-001"), rid)  # no slot: the id as before
        finally:
            project.SCRATCH = saved_scratch
            if saved_slot is None: os.environ.pop("NAWAH_RUN_SLOT", None)
            else: os.environ["NAWAH_RUN_SLOT"] = saved_slot
        self.assertNotEqual(ids[0], ids[1])
        self.assertEqual([i[-2:] for i in ids], ["-a", "-b"])
        # the slotted id is a valid evidence run (evidence-run and evidence-verdict run_id)
        r = base_records(); write_all(r)
        d = TMP / "evidence" / ids[0]
        if d.exists(): shutil.rmtree(d)
        (TMP / make_evidence(r, "TST-M0-001")).rename(d)
        for f in ("run.json", "verdict.json"):
            j = json.loads((d / f).read_text()); j["run_id"] = ids[0]; (d / f).write_text(json.dumps(j))
        r["tests"][0]["verdict"] = "PASS"; r["tests"][0]["evidence_refs"] = [f"evidence/{ids[0]}"]
        write_all(r)
        self.assertEqual(project.validate_records(verbose=False), 0)

    def test_checkpoint_position_follows_the_records(self):
        # Review 2026-10-19 (T-8): project-state said M2/WP-07 during M5.
        r = base_records()
        w0 = r["work-items"][0]
        w1 = copy.deepcopy(w0); w1["id"] = "WP-01"; w1["depends_on"] = ["WP-00"]; w1["actions"] = ["next one"]
        order = ["WP-00", "WP-01"]
        pos = project.derive_position([w0, w1], r["requirements"], order)
        self.assertEqual((pos["current_task"], pos["current_stage"]), ("WP-00", "M0"))  # the order's first
        w0["status"] = "done"
        self.assertEqual(project.derive_position([w0, w1], r["requirements"], order)["current_task"], "WP-01")
        w1["status"] = "active"
        pos = project.derive_position([w0, w1], r["requirements"])
        self.assertEqual(pos["current_task"], "WP-01"); self.assertEqual(pos["next_action"], "WP-01: next one")
        r["requirements"][0]["implementation_status"] = "verified_in_scope"
        self.assertEqual(project.derive_position([w0, w1], r["requirements"])["completed_requirement_ids"], ["REQ-M0-001"])

def state_file(**over):
    """A valid docs/project-state.json under TMP (written after write_all), with `over` on top."""
    st = {"schema_version": SV, "project_id": "p", "prompt_version": "0", "prompt_digest": "unknown", "project_root": ".",
          "source_revision": "unknown", "dirty_state": False, "current_stage": "M0", "current_task": None,
          "completed_requirement_ids": [], "last_run_id": None, "blockers": [], "next_action": "x", "required_inputs": [],
          "runner_status": "idle", "checkpoint_generation": 0, "event_sequence": 0, "pending_operations": [], "budget_counters": {},
          "next_retry_at": None, "cancellation_state": "none", "lease": None, "host_fingerprint": "h", "errata_version": "0",
          "pending_decision_ids": [], "unknown_fields": {}}
    st.update(over)
    docs = TMP / "docs"
    (docs / "prompt").mkdir(exist_ok=True)
    (docs / "prompt" / "OS-EXEC-AR-v0.md").write_text("p")
    (docs / "project-state.json").write_text(json.dumps(st))

def decision(i, status, blocked=()):
    return {"id": i, "question": "q", "options": ["A", "B"], "recommendation": "A", "impact": "i", "blocked_task_ids": list(blocked),
            "requested_at": "2026-01-01T00:00:00Z", "status": status}

def policy(item):
    """The methodology file under TMP: `item` is section 7's fifth item; a fifth item of two other
    sections names other work items, which are not the order."""
    d = TMP / "docs" / "policies"
    d.mkdir(parents=True, exist_ok=True)
    (d / "team-methodology.md").write_text(
        "# m\n\n## 6. x\n\n5. **الترتيب:** WP-96\n\n## 7. التبسيط\n\n4. y WP-97\n" + item + "\n6. z WP-98\n\n## 8. w\n\n5. WP-99\n", encoding="utf-8")

class Position(unittest.TestCase):
    """WP-165 (the owner's note of 2026-11-19): docs/project-state.json named WP-69 as the next
    step at two closes, the first ready item of the file, while the owner's order named another;
    and it listed four answered decisions as pending and left an open one out."""

    def items(self):
        r = base_records()
        w = r["work-items"][0]
        hist = {"planned": ["planned"], "active": ["planned", "active"], "done": ["planned", "active", "done"]}
        def item(i, deps=(), status="planned"):
            x = copy.deepcopy(w)
            x.update(id=i, depends_on=list(deps), status=status, status_history=hist[status], actions=[f"title of {i}"])
            return x
        return r, item

    def validate(self, r, **kw):
        write_all(r)
        return project.validate_records(verbose=False, **kw)

    def test_the_next_step_is_the_owners_order_not_the_files(self):
        r, item = self.items()
        # In the file a ready item of no order comes first, as WP-69 did.
        ws = [item("WP-69"), item("WP-01", status="done"), item("WP-61", ["WP-01"]), item("WP-62", ["WP-61", "WP-64"]),
              item("WP-64", ["WP-65"]), item("WP-65")]
        order = ["WP-01", "WP-61", "WP-62"]
        pos = project.derive_position(ws, r["requirements"], order)
        self.assertEqual((pos["current_task"], pos["next_action"]), ("WP-61", "WP-61: title of WP-61"))
        # Without an order there is no next step: the file's order is not a plan.
        for none in (None, []):
            pos = project.derive_position(ws, r["requirements"], none)
            self.assertIsNone(pos["current_task"])
            self.assertTrue(pos["next_action"].startswith("no next step"), pos["next_action"])
        # An ordered item that waits gives way to its first dependency that is not done, and that
        # one to its own.
        ws[2]["status"] = "done"
        self.assertEqual(project.derive_position(ws, r["requirements"], order)["current_task"], "WP-65")
        ws[5]["status"] = "done"
        self.assertEqual(project.derive_position(ws, r["requirements"], order)["current_task"], "WP-64")
        ws[4]["status"] = "done"
        self.assertEqual(project.derive_position(ws, r["requirements"], order)["current_task"], "WP-62")
        # An active item is the current task whatever the order says.
        ws[0]["status"] = "active"
        self.assertEqual(project.derive_position(ws, r["requirements"], order)["current_task"], "WP-69")
        # The whole order done: no next step, and the task is None, not the file's first.
        ws[0]["status"] = "planned"; ws[3]["status"] = "done"
        pos = project.derive_position(ws, r["requirements"], order)
        self.assertIsNone(pos["current_task"]); self.assertIsNone(pos["current_stage"])
        self.assertTrue(pos["next_action"].startswith("no next step"), pos["next_action"])

    def step(self, ws, order):
        """derive_position's task, with a hang turned into a failure (the review round: a cycle)."""
        def late(*_):
            raise AssertionError("derive_position did not end")
        old = signal.signal(signal.SIGALRM, late); signal.alarm(5)
        try:
            return project.derive_position(ws, [], order)
        finally:
            signal.alarm(0); signal.signal(signal.SIGALRM, old)

    def test_the_next_step_on_records_that_are_not_tidy(self):
        """The review round (red team): an order or records in a form the first cases did not have."""
        r, item = self.items()
        # An id the records do not hold is passed over (validate-records names it), not a crash.
        self.assertEqual(self.step([item("WP-02")], ["WP-77", "WP-02"])["current_task"], "WP-02")
        # A dependency the records do not hold does not stop the step (validate-records names it),
        # and an item without an action still has a text.
        bare = item("WP-12", ["WP-78"]); bare["actions"] = []
        pos = self.step([bare], ["WP-12"])
        self.assertEqual((pos["current_task"], pos["next_action"]), ("WP-12", "WP-12: (no action is written)"))
        # Two dependencies not done at once: the first one written.
        ws = [item("WP-03", ["WP-05", "WP-04"]), item("WP-04"), item("WP-05")]
        self.assertEqual(self.step(ws, ["WP-03"])["current_task"], "WP-05")
        # A superseded item stands for the one that took its place, in the order and as a dependency.
        old = item("WP-06"); old.update(status="superseded", status_history=["planned", "superseded"], superseded_by="WP-07")
        ws = [old, item("WP-07"), item("WP-08", ["WP-06"])]
        self.assertEqual(self.step(ws, ["WP-06"])["current_task"], "WP-07")
        self.assertEqual(self.step(ws, ["WP-08"])["current_task"], "WP-07")
        ws[1]["status"] = "done"
        self.assertEqual(self.step(ws, ["WP-08"])["current_task"], "WP-08")
        self.assertIsNone(self.step(ws, ["WP-06"])["current_task"])
        # A cycle (an error validate-records reports) ends where it closes; nothing hangs.
        ws = [item("WP-09", ["WP-10"]), item("WP-10", ["WP-09"])]
        self.assertEqual(self.step(ws, ["WP-09"])["current_task"], "WP-10")
        # A blocked item is the next step, and the text says it is blocked and by what.
        b = item("WP-11"); b.update(status="blocked", status_history=["planned", "active", "blocked"], blocker="DEC-002")
        pos = self.step([b], ["WP-11"])
        self.assertEqual((pos["current_task"], pos["next_action"]), ("WP-11", "WP-11: blocked (DEC-002): title of WP-11"))

    def test_the_order_is_item_five_of_section_seven(self):
        text = ("# t\n\n## 6. other\n\n5. **الترتيب:** WP-96\n\n## 7. التبسيط\n\n4. x WP-97\n"
                "5. **الترتيب:** WP-149 (K-3) ثم WP-130، ثم الطريق: WP-107 ← WP-101 ← WP-51.\n6. y WP-98\n\n## 8. z\n\n5. WP-99\n")
        self.assertEqual(project.plan_order(text), ["WP-149", "WP-130", "WP-107", "WP-101", "WP-51"])
        self.assertIsNone(project.plan_order("## 7. x\n\n4. no fifth item WP-01\n"))
        self.assertIsNone(project.plan_order("## 6. x\n\n5. **الترتيب:** WP-01\n"))
        self.assertIsNone(project.plan_order("## 7. x\n\n5. **الترتيب:** no work item is named\n"))
        # The review round: a section 70, another item of section 7 under the same label, and
        # labels that are not the order's are not the order.
        self.assertEqual(project.plan_order("## 70. far\n\n5. **الترتيب:** WP-95\n\n## 7. x\n\n4. **الترتيب:** WP-97\n5. **الترتيب:** WP-01 ثم WP-02.\n"),
                         ["WP-01", "WP-02"])
        for label in ("5. **الترتيبات القديمة:** WP-01", "5. **الترتيب** WP-01", "5. الترتيب: WP-01"):
            self.assertIsNone(project.plan_order("## 7. x\n\n" + label + "\n"), label)

    def test_checkpoint_writes_the_ordered_step_and_the_open_decisions(self):
        r, item = self.items()
        r["work-items"] = [item("WP-69"), item("WP-00")]
        r["decisions-pending"] = [decision("DEC-001", "answered"), decision("DEC-002", "open"), decision("DEC-003", "withdrawn"),
                                  decision("DEC-004", "open")]
        write_all(r); policy("5. **الترتيب:** WP-00.")
        state_file(current_task="WP-69", next_action="WP-69: stale", pending_decision_ids=["DEC-001", "DEC-002"])
        # The checkpoint's event goes under evidence/automation: the other cases expect run directories alone there.
        self.addCleanup(shutil.rmtree, TMP / "evidence" / "automation", ignore_errors=True)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(project.cmd_checkpoint(), 0, out.getvalue())
            self.assertEqual(project.cmd_status(True), 0)
        st = json.loads((TMP / "docs" / "project-state.json").read_text())
        self.assertEqual((st["current_task"], st["next_action"]), ("WP-00", "WP-00: title of WP-00"))
        self.assertEqual(st["pending_decision_ids"], ["DEC-002", "DEC-004"])
        shown = json.loads(out.getvalue()[out.getvalue().index("{"):])
        self.assertEqual((shown["next_task"], shown["decisions_pending"]), ("WP-00", ["DEC-002", "DEC-004"]))
        self.assertEqual(project.validate_records(verbose=False, strict=True), 0)
        # The order done (the item closed with its evidence): the task is cleared, not left.
        ref = make_evidence(r, "TST-M0-001")
        r["tests"][0].update(verdict="PASS", evidence_refs=[ref])
        r["work-items"][1].update(status="done", status_history=["planned", "active", "done"], evidence_refs=[ref])
        write_all(r); policy("5. **الترتيب:** WP-00."); state_file(**st)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(project.cmd_checkpoint(), 0)
        st = json.loads((TMP / "docs" / "project-state.json").read_text())
        self.assertIsNone(st["current_task"])
        self.assertTrue(st["next_action"].startswith("no next step"), st["next_action"])

    def test_a_state_file_that_contradicts_the_records_fails_the_strict_check(self):
        self.contradicting_state_fails(strict=True)

    def test_a_state_file_that_contradicts_the_records_fails_the_gate_mode(self):
        # WP-182 red team: the gate mode is everything --strict checks; the project-state check
        # read the parameter strict, so under --gate alone a contradicting state file was a warning.
        for mode in (dict(gate=True), dict(gate=True, strict=True)):
            with self.subTest(**mode):
                self.contradicting_state_fails(**mode)

    def contradicting_state_fails(self, **mode):
        r, item = self.items()
        r["work-items"] = [item("WP-69"), item("WP-00")]
        r["decisions-pending"] = [decision("DEC-001", "answered"), decision("DEC-002", "open")]
        write_all(r); policy("5. **الترتيب:** WP-00.")
        good = dict(current_task="WP-00", next_action="WP-00: title of WP-00", pending_decision_ids=["DEC-002"])
        if mode.get("gate"):
            # WP-185 (f): under --gate the state file's revision is a commit of the tree's history
            # (a scratch repository at TMP), as a checkpoint leaves it.
            state_file(); self.addCleanup(shutil.rmtree, TMP / ".git", True)
            if (TMP / ".git").exists(): shutil.rmtree(TMP / ".git")
            git_in_tmp("init", "-q"); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records")
            good["source_revision"] = git_in_tmp("rev-parse", "HEAD")
        state_file(**good)
        self.assertEqual(project.validate_records(verbose=False, **mode), 0)
        for bad, word in ((dict(current_task="WP-69", next_action="WP-69: title of WP-69"), "current_task WP-69"),
                          (dict(next_action="WP-00: an older title"), "an older title"),
                          (dict(pending_decision_ids=["DEC-001", "DEC-002"]), "DEC-001"),
                          (dict(pending_decision_ids=[]), "DEC-002")):
            state_file(**{**good, **bad})
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertNotEqual(project.validate_records(verbose=True, **mode), 0, bad)
            lines = [l for l in out.getvalue().splitlines() if l.startswith("ERROR project-state")]
            self.assertEqual(len(lines), 1, out.getvalue())
            self.assertIn(word, lines[0]); self.assertIn("checkpoint pending", lines[0])
            # Between checkpoints it is a warning: a checkpoint repairs it, and is refused on errors.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(project.validate_records(verbose=True), 0, bad)
            self.assertIn("WARN project-state", out.getvalue()); self.assertIn(word, out.getvalue())

    def test_the_owners_order_must_be_readable_and_name_work_items(self):
        r, item = self.items()
        r["work-items"] = [item("WP-00")]
        write_all(r)
        state_file(current_task="WP-00", next_action="WP-00: title of WP-00")
        self.assertNotEqual(project.validate_records(verbose=False), 0, "no methodology file")
        policy("4. b")
        self.assertNotEqual(project.validate_records(verbose=False), 0, "no fifth item")
        policy("5. **الترتيب:** WP-00 ← WP-77.")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertNotEqual(project.validate_records(verbose=True), 0, "an unknown work item")
        self.assertIn("WP-77", out.getvalue())
        policy("5. **الترتيب:** WP-00.")
        self.assertEqual(project.validate_records(verbose=False), 0)
        # A tree without a state file is not judged by an order (the fixtures of the other cases).
        (TMP / "docs" / "project-state.json").unlink(); (TMP / "docs" / "policies" / "team-methodology.md").unlink()
        self.assertEqual(project.validate_records(verbose=False), 0)

    def test_a_blocker_that_names_a_decision_names_an_open_one(self):
        r, item = self.items()
        w = item("WP-00"); w["blocker"] = "DEC-001"
        r["work-items"] = [w]
        r["decisions-pending"] = [decision("DEC-001", "answered", ["WP-00"])]
        self.assertNotEqual(self.validate(r), 0, "the decision is answered")
        r["decisions-pending"][0]["status"] = "open"
        self.assertEqual(self.validate(r), 0)
        w["blocker"] = "DEC-009"
        self.assertNotEqual(self.validate(r), 0, "no such decision")
        w["blocker"] = "waits for the lab"
        self.assertEqual(self.validate(r), 0, "a text that names no decision is not judged")
        # The review round: a decision named inside a text is judged as one named alone.
        w["blocker"] = "waits for the lab; see DEC-001"
        self.assertEqual(self.validate(r), 0, "the decision it names is open")
        r["decisions-pending"][0]["status"] = "answered"
        self.assertNotEqual(self.validate(r), 0, "the decision it names is answered")


class OracleSingleSource(unittest.TestCase):
    """WP-92: a host suite's oracle (HOST_SUITES) or a guest case's (target.json) is the one
    source of the record's `oracle`; validate-records names a difference as an error and
    `sync-oracles` rewrites the record from its source (2026-11-14: 31 records had drifted)."""

    def records(self, oracle="exit 0", extra=()):
        r = base_records(); r["tests"][0]["oracle"] = oracle
        r["requirements"][0]["test_ids"] += [t["id"] for t in extra]
        r["tests"] += [dict(t) for t in extra]
        write_all(r)
        tests = TMP / "docs" / "tests.json"
        project.write_json(tests, project.load_json(tests))  # the repository's own format (indent=1)
        return tests

    def guest_target(self, oracle):
        p = TMP / "platform" / "unit-qemu" / "target.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"suites": {"M1": [{"test_id": "TST-M1-BOOT", "oracle": oracle}]},
                                 "boot_oracle": {"test_id": "TST-M1-BOOT", "oracle": "fallback, not the source"},
                                 "build": {"test_id": "TST-M1-BUILD"}}))
        self.addCleanup(shutil.rmtree, TMP / "platform", True)

    def validate(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = project.validate_records(verbose=True)
        return rc, out.getvalue()

    def sync(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = project.main(["sync-oracles", *args])
        return rc, out.getvalue()

    def oracles(self, tests):
        return {t["id"]: t for t in project.load_json(tests)["records"]}

    def test_an_oracle_that_differs_from_its_source_is_an_error_naming_the_test(self):
        self.records(oracle="exit 0 and twelve cases it never runs")
        rc, out = self.validate()
        self.assertEqual(rc, 50, out)
        self.assertIn("tests/TST-M0-001", out); self.assertIn("sync-oracles", out)
        # a guest case: the suite case of target.json is the source, boot_oracle only a fallback
        # and a target's build: the one text cmd_build writes into every build verdict
        guest = {"id": "TST-M1-BOOT", "requirement_ids": ["REQ-M0-001"], "layer": "guest", "oracle": "the suite case's text",
                 "command": "x", "verdict": "NOT_RUN", "evidence_refs": []}
        build = dict(guest, id="TST-M1-BUILD", oracle="all build steps exit 0 and artifact exists")
        self.records(extra=[guest, build]); self.guest_target("the suite case's text")
        self.assertEqual(self.validate()[0], 0)
        self.guest_target("the suite case's text, rewritten")
        rc, out = self.validate()
        self.assertEqual(rc, 50, out); self.assertIn("tests/TST-M1-BOOT", out); self.assertNotIn("tests/TST-M1-BUILD", out)
        self.records(extra=[guest, dict(build, oracle="a PE32+ artifact the build never checks")])
        rc, out = self.validate()
        self.assertIn("tests/TST-M1-BUILD", out)

    def test_sync_rewrites_from_the_source_and_leaves_a_record_without_one(self):
        own = {"id": "TST-M0-099", "requirement_ids": ["REQ-M0-001"], "layer": "host_unit", "oracle": "a hand-written oracle",
               "command": "x", "verdict": "NOT_RUN", "evidence_refs": []}
        tests = self.records(oracle="exit 0, and a stale sentence", extra=[own])
        rc, out = self.sync()
        self.assertEqual(rc, 0, out); self.assertIn("TST-M0-001", out)
        recs = self.oracles(tests)
        self.assertEqual(recs["TST-M0-001"]["oracle"], "exit 0")
        self.assertEqual(recs["TST-M0-099"]["oracle"], "a hand-written oracle")
        self.assertEqual(self.validate()[0], 0)

    def test_a_dated_note_survives_a_sync_and_an_undated_one_is_refused(self):
        tests = self.records(oracle="exit 0 2026-11-10 (WP-64): a note appended by hand")
        r = project.load_json(tests)
        r["records"][0]["oracle_notes"] = ["2026-11-10 (WP-64): a contract-driven change, not a weakened gate"]
        project.write_json(tests, r)
        self.assertEqual(self.sync()[0], 0)
        t = self.oracles(tests)["TST-M0-001"]
        self.assertEqual(t["oracle"], "exit 0")
        self.assertEqual(t["oracle_notes"], ["2026-11-10 (WP-64): a contract-driven change, not a weakened gate"])
        self.assertEqual(self.validate()[0], 0)
        r = project.load_json(tests); r["records"][0]["oracle_notes"] = ["a note without its date"]; project.write_json(tests, r)
        self.assertEqual(self.validate()[0], 50)

    def test_sync_check_writes_nothing_and_fails_on_a_difference(self):
        tests = self.records(oracle="exit 0 and more")
        before = tests.read_bytes()
        rc, out = self.sync("--check")
        self.assertNotEqual(rc, 0, out); self.assertIn("TST-M0-001", out)
        self.assertEqual(tests.read_bytes(), before)
        self.assertEqual(self.sync()[0], 0)
        self.assertEqual(self.sync("--check")[0], 0)

    def test_sync_writes_the_oracle_field_alone(self):
        # source to record, never the verdict, its evidence, the stale policy or the notes
        tests = self.records(oracle="exit 0 and more")
        ev = make_evidence(None, "TST-M0-001")
        r = project.load_json(tests); t = r["records"][0]
        t.update(verdict="PASS", evidence_refs=[ev], stale_policy="warn", verdict_reason="r", oracle_notes=["2026-11-14 (WP-92): kept"])
        project.write_json(tests, r)
        before = project.load_json(tests)
        with unittest.mock.patch.object(project, "STALE_WARN_TESTS", ("TST-M0-001",)):
            self.assertEqual(self.sync()[0], 0)
        after = project.load_json(tests)
        before["records"][0]["oracle"] = "exit 0"
        self.assertEqual(after, before)

    def test_strict_a_pass_oracle_must_equal_the_one_its_evidence_ran_with(self):
        # A source edited to say less, then synced, must not validate until CI re-runs the test:
        # the runner wrote the oracle it ran with into verdict.json (write_verdict). No exemption
        # for stale_policy warn (the mutation gates).
        for policy in (None, "warn"):
            tests = self.records()
            ev = make_evidence(None, "TST-M0-001", oracle="exit 0")
            r = project.load_json(tests); r["records"][0].update(verdict="PASS", evidence_refs=[ev])
            if policy: r["records"][0]["stale_policy"] = policy
            project.write_json(tests, r)
            allow = unittest.mock.patch.object(project, "STALE_WARN_TESTS", ("TST-M0-001",))
            allow.start(); self.addCleanup(allow.stop)
            self.assertEqual(project.validate_records(verbose=False, strict=True), 0)
            weaker = {"M0": [dict(project.HOST_SUITES["M0"][0], oracle="exit 0 (says less)")]}
            with unittest.mock.patch.object(project, "HOST_SUITES", weaker):
                self.assertEqual(self.sync()[0], 0)
                self.assertEqual(project.validate_records(verbose=False), 0)  # committed state: not strict
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = project.validate_records(verbose=True, strict=True)
                self.assertEqual(rc, 50, policy); self.assertIn("tests/TST-M0-001", out.getvalue())

    def test_gate_a_pass_oracle_must_equal_the_one_its_evidence_ran_with(self):
        # WP-182 red team, round 2: what --strict refuses of a PASS whose oracle changed since its
        # run, --gate alone refuses too, stale_policy warn included.
        for policy in (None, "warn"):
            with self.subTest(policy=policy):
                fresh_evidence(); tests = self.records()
                ev = make_imported_evidence("TST-M0-001", oracle="exit 0")
                r = project.load_json(tests); r["records"][0].update(verdict="PASS", evidence_refs=[ev])
                if policy: r["records"][0]["stale_policy"] = policy
                project.write_json(tests, r)
                with unittest.mock.patch.object(project, "STALE_WARN_TESTS", ("TST-M0-001",)):
                    with checkpointed():
                        self.assertEqual(project.validate_records(verbose=False, gate=True), 0)
                    weaker = {"M0": [dict(project.HOST_SUITES["M0"][0], oracle="exit 0 (says less)")]}
                    with unittest.mock.patch.object(project, "HOST_SUITES", weaker):
                        self.assertEqual(self.sync()[0], 0)
                        for mode in (dict(strict=True), dict(gate=True), dict(gate=True, strict=True)):
                            out = io.StringIO()
                            with contextlib.redirect_stdout(out), checkpointed(mode.get("gate", False)):
                                rc = project.validate_records(verbose=True, **mode)
                            self.assertEqual(rc, 50, f"{policy} {mode}\n{out.getvalue()}")
                            self.assertTrue(any(l.startswith("ERROR tests/TST-M0-001") and "oracle differs" in l
                                                for l in out.getvalue().splitlines()), f"{policy} {mode}\n{out.getvalue()}")

    def test_two_sources_with_different_texts_for_one_id_are_an_error(self):
        # A host case and a guest case (or two guest cases) that both run under one id must
        # state one text; the first source winning silently hid such a split. A boot_oracle
        # shadowed by a suite case is never run (cmd_boot) and is no source.
        tests = self.records()
        p = TMP / "platform" / "unit-qemu" / "target.json"; p.parent.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, TMP / "platform", True)
        p.write_text(json.dumps({"suites": {"M1": [{"test_id": "TST-M0-001", "oracle": "exit 0"}]}}))
        self.assertEqual(self.validate()[0], 0)
        p.write_text(json.dumps({"suites": {"M1": [{"test_id": "TST-M0-001", "oracle": "exit 0 and a second text"}]}}))
        rc, out = self.validate()
        self.assertEqual(rc, 50, out); self.assertIn("tests/TST-M0-001", out); self.assertIn("two sources", out)
        before = tests.read_bytes()
        rc, out = self.sync()
        self.assertEqual(rc, 50, out); self.assertIn("TST-M0-001", out)
        self.assertEqual(tests.read_bytes(), before)

    def test_a_boot_oracle_is_shadowed_only_by_its_own_targets_suite_case(self):
        # Target A runs TST-M9-X as a suite case; target B has no suite case for it, so B's
        # boot_oracle is run and is a second source: different texts are an error.
        tests = self.records()
        self.addCleanup(shutil.rmtree, TMP / "platform", True)
        for name, body in (("unit-a", {"suites": {"M1": [{"test_id": "TST-M9-X", "oracle": "a"}]}}),
                           ("unit-b", {"suites": {}, "boot_oracle": {"test_id": "TST-M9-X", "oracle": "b"}})):
            p = TMP / "platform" / name / "target.json"; p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(body))
        rc, out = self.validate()
        self.assertEqual(rc, 50, out); self.assertIn("tests/TST-M9-X", out); self.assertIn("two sources", out)
        before = tests.read_bytes()
        rc, out = self.sync()
        self.assertEqual(rc, 50, out); self.assertEqual(tests.read_bytes(), before)

    def test_sync_keeps_the_file_format_one_line_changes(self):
        tests = self.records(oracle="exit 0 and more")
        before = tests.read_text(encoding="utf-8").splitlines()
        self.assertEqual(self.sync()[0], 0)
        after = tests.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(before), len(after))
        self.assertEqual([(a, b) for a, b in zip(before, after) if a != b], [('   "oracle": "exit 0 and more",', '   "oracle": "exit 0",')])
        self.assertTrue(tests.read_text(encoding="utf-8").endswith("}\n"))


def _first_difference(gen, disk, path="$"):
    """The first key path where two parsed schemas differ, key order included, or None."""
    if isinstance(gen, dict) and isinstance(disk, dict):
        if list(gen) != list(disk):
            only_gen = [k for k in gen if k not in disk]
            only_disk = [k for k in disk if k not in gen]
            if only_gen:
                return f"{path}.{only_gen[0]} (generator only)"
            if only_disk:
                return f"{path}.{only_disk[0]} (disk only)"
            return f"{path} (key order: generator {list(gen)}, disk {list(disk)})"
        for k in gen:
            d = _first_difference(gen[k], disk[k], f"{path}.{k}")
            if d:
                return d
        return None
    if isinstance(gen, list) and isinstance(disk, list):
        for i, (a, b) in enumerate(zip(gen, disk)):
            d = _first_difference(a, b, f"{path}[{i}]")
            if d:
                return d
        return None if len(gen) == len(disk) else f"{path} (length: generator {len(gen)}, disk {len(disk)})"
    return None if (type(gen), gen) == (type(disk), disk) else f"{path} (generator {gen!r}, disk {disk!r})"


class SchemasGenerator(unittest.TestCase):
    # WP-187: tools/schemas_gen.py is the single source of docs/schemas; nothing compared the two,
    # and WP-65 edited evidence-run on disk alone and added evidence-import on disk alone.
    def test_schemas_gen_matches_docs_schemas(self):
        # In memory, nothing written: every schema the generator produces is on disk byte for byte
        # as its own writer would write it, and every schema on disk is one the generator produces.
        spec = importlib.util.spec_from_file_location("schemas_gen_wp187", REPO / "tools" / "schemas_gen.py")
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        produced = {f"{name}.schema.json": json.dumps(s, ensure_ascii=False, indent=1) + "\n" for name, s in gen.schemas.items()}
        on_disk = {p.name: p.read_text(encoding="utf-8") for p in (REPO / "docs" / "schemas").glob("*.schema.json")}
        self.assertEqual(sorted(set(on_disk) - set(produced)), [], "on disk, not produced by tools/schemas_gen.py")
        self.assertEqual(sorted(set(produced) - set(on_disk)), [], "produced by tools/schemas_gen.py, not on disk")
        for name in sorted(produced):
            if produced[name] != on_disk[name]:
                where = _first_difference(json.loads(produced[name]), json.loads(on_disk[name])) or "(formatting)"
                self.fail(f"{name} differs from tools/schemas_gen.py first at {where}")


class BuildRecordSchema(unittest.TestCase):
    # WP-189: build/<target>/build-record.json, written by prepare_disk, against evidence-build.
    def good(self):
        sha = "ab" * 32
        return {"schema_version": "1.0.0", "target": "pc-qemu", "source_revision": "e3bc2e15b6" + "0" * 30, "build_id": "e3bc2e15b600",
                "volume_sha256": "ef" * 32,
                "recipe": [{"volume_path": "HELLO.TXT", "source": "build/pc-qemu/lab-hello.txt", "sha256": "12" * 32},
                           {"volume_path": "SYSTEM/APPS/CLOCK.ELF", "source": "build/pc-qemu/apps/clock.elf", "sha256": sha},
                           {"volume_path": "SYSTEM/APPS/CLOCK.APP", "source": "platform/pc-qemu/apps/CLOCK.APP", "sha256": "34" * 32},
                           {"volume_path": "SYSTEM/APPS/NOTES.APP", "source": "platform/pc-qemu/apps/NOTES.APP", "sha256": "56" * 32}],
                "entries": [{"id": "clock", "entry_path": "SYSTEM/APPS/CLOCK.APP", "entry_sha256": "34" * 32, "image_path": "SYSTEM/APPS/CLOCK.ELF",
                             "crate": "user/apps/clock", "image_sha256": sha, "refused": None, "duplicates": []},
                            {"id": "notes", "entry_path": "SYSTEM/APPS/NOTES.APP", "entry_sha256": "56" * 32, "image_path": None,
                             "crate": None, "image_sha256": None, "refused": "BAD_ELF", "duplicates": []}]}

    def errors(self, record):
        import jsonschema
        schema = json.loads((REPO / "docs" / "schemas" / "evidence-build.schema.json").read_text(encoding="utf-8"))
        return list(jsonschema.Draft202012Validator(schema).iter_errors(record))

    def test_a_good_build_record_validates(self):
        self.assertEqual(self.errors(self.good()), [])

    def test_a_build_record_missing_any_field_is_refused(self):
        top = ["schema_version", "target", "source_revision", "build_id", "volume_sha256", "recipe", "entries"]
        line = ["volume_path", "source", "sha256"]
        entry = ["id", "entry_path", "entry_sha256", "image_path", "crate", "image_sha256", "refused", "duplicates"]
        for where, fields in (("top", top), ("recipe", line), ("entries", entry)):
            for f in fields:
                with self.subTest(where=where, field=f):
                    r = self.good()
                    for obj in ([r] if where == "top" else r[where]):  # both lines, both entries
                        del obj[f]
                    self.assertNotEqual(self.errors(r), [])
                    r = self.good()
                    if where != "top":
                        del r[where][1][f]  # the second one alone
                        self.assertNotEqual(self.errors(r), [])


    def test_the_schema_admits_only_the_tables_combinations(self):
        # WP-189 item 5. An entry is (a) refused: no image, crate, digest or duplicates; (b) accepted
        # with its image placed: a path under SYSTEM/APPS/, a digest, a crate or none, duplicates;
        # (c) accepted with nothing placed at its path: the path, no crate, digest or duplicates.
        sha = "cd" * 32
        accepted = {"image_path": "SYSTEM/APPS/CLOCK.ELF", "crate": None, "image_sha256": None, "refused": None, "duplicates": []}
        self.assertEqual(self.errors(self.with_entry(accepted)), [])  # (c)
        bad = {
            "refused with an image path": {"refused": "BAD_ELF"},
            "refused with a duplicate": {"refused": "BAD_ELF", "image_path": None, "duplicates": ["SYSTEM/X.ELF"]},
            "refused with a crate": {"refused": "BAD_ELF", "image_path": None, "crate": "user/apps/clock"},
            "refused with a digest": {"refused": "BAD_ELF", "image_path": None, "image_sha256": sha},
            "an unknown refusal": {"refused": "NO_SUCH", "image_path": None},
            "accepted without an image path": {"image_path": None},
            "an image path outside SYSTEM/APPS": {"image_path": "SYSTEM/CLOCK.ELF"},
            "a crate without a digest": {"crate": "user/apps/clock"},
            "duplicates without a digest": {"duplicates": ["SYSTEM/X.ELF"]},
            "an entry path outside SYSTEM/APPS": {"entry_path": "SYSTEM/CLOCK.APP"},
            "an entry path not .APP": {"entry_path": "SYSTEM/APPS/CLOCK.TXT"},
            "a field more in an entry": {"extra": 1},
        }
        for name, change in bad.items():
            with self.subTest(name):
                self.assertNotEqual(self.errors(self.with_entry(dict(accepted, **change))), [])
        for name, change in {"no recipe line": lambda r: r.update(recipe=[]),
                             "a revision that is no hex": lambda r: r.update(source_revision="unknown"),
                             "a revision of 6 hex": lambda r: r.update(source_revision="abcdef"),
                             # WP-189 round 6 (D3): the volume's digest is 64 lower-case hex.
                             "a volume digest of 63 hex": lambda r: r.update(volume_sha256="e" * 63),
                             "a volume digest in upper case": lambda r: r.update(volume_sha256="EF" * 32),
                             "a field more at the top": lambda r: r.update(extra=1),
                             "a field more in a recipe line": lambda r: r["recipe"][0].update(extra=1)}.items():
            with self.subTest(name):
                r = self.good()
                change(r)
                self.assertNotEqual(self.errors(r), [])

    def test_a_trailing_newline_is_refused_in_each_form(self):
        # WP-189 round 7 (E8, the fifth red team's V3, V6-V8, V10): `$` in a Python pattern matches
        # before a final newline; the check matches each form whole, and so does the schema.
        sys.path.insert(0, str(REPO / "tools"))
        import project
        fields = {"schema_version": (lambda r: r, "schema_version"), "source_revision": (lambda r: r, "source_revision"),
                  "volume_sha256": (lambda r: r, "volume_sha256"),
                  "volume_path": (lambda r: r["recipe"][0], "recipe[0].volume_path"), "source": (lambda r: r["recipe"][0], "recipe[0].source"),
                  "sha256": (lambda r: r["recipe"][0], "recipe[0].sha256"),
                  "entry_sha256": (lambda r: r["entries"][0], "entries[0].entry_sha256"),
                  "image_sha256": (lambda r: r["entries"][0], "entries[0].image_sha256")}
        for field, (where, named) in fields.items():
            with self.subTest(field=field):
                r = self.good()
                where(r)[field] += "\n"
                # Round 8: the whole-form rule's own reason, for each of the eight.
                self.assertIn(f"{named} is not of its form, whole", project.check_build_record(r), field)
                self.assertNotEqual(self.errors(r), [], field)

    def with_entry(self, fields):
        r = self.good()
        r["entries"][0].update(fields)
        return r

    def test_check_build_record_refuses_what_the_schema_cannot_say(self):
        sys.path.insert(0, str(REPO / "tools"))
        import project
        self.assertEqual(project.check_build_record(self.good()), [])
        cases = {
            "a volume path twice": lambda r: r["recipe"].append(dict(r["recipe"][0])),
            "an image digest that is not its recipe line's": lambda r: r["entries"][0].update(image_sha256="ef" * 32),
            # the image's own line missing alone (s21): no crate, the duplicates as they would be
            "an image digest with no recipe line": lambda r: r["entries"][0].update(image_path="SYSTEM/APPS/OTHER.ELF", crate=None,
                                                                                     duplicates=["SYSTEM/APPS/CLOCK.ELF"]),
            "an entry digest that is not its recipe line's": lambda r: r["entries"][0].update(entry_sha256="ef" * 32),
            "an entry with no recipe line": lambda r: r["entries"][1].update(entry_path="SYSTEM/APPS/ABSENT.APP"),
            "a duplicate that is not on the volume": lambda r: r["entries"][0].update(duplicates=["SYSTEM/X.ELF"]),
            # The red team's second round: an entry dropped, a crate kept over an override's bytes,
            # a duplicate removed.
            "an entry dropped": lambda r: r["entries"].pop(1),
            "an entry given twice": lambda r: r["entries"].append(dict(r["entries"][1])),
            "a crate over bytes the build did not make": lambda r: r["recipe"][1].update(source="build/pc-qemu/apps/svc.elf"),
            "a crate that is not the image's": lambda r: r["entries"][0].update(crate="user/apps/notes"),
            # Round 4 (the auditor's A1 and the red team's third pass).
            "an image on the volume with no digest": lambda r: r["entries"][0].update(image_sha256=None, crate=None),
            "a duplicate removed from an entry with no crate": lambda r: (r["recipe"].append({"volume_path": "SYSTEM/COPY.ELF",
                "source": "build/pc-qemu/apps/clock.elf", "sha256": r["recipe"][1]["sha256"]}), r["entries"][0].update(crate=None, duplicates=[])),
            "an entry with no recipe line beside the others": lambda r: r["entries"].append(dict(r["entries"][1], entry_path="SYSTEM/APPS/ABSENT.APP", id="absent")),
            "a volume path not in upper case": lambda r: r["recipe"].append({"volume_path": "system/apps/clock.elf", "source": "build/pc-qemu/lab-hello.txt", "sha256": "12" * 32}),
            "a registry line in lower case with its entry dropped": lambda r: (r["recipe"][3].update(volume_path="SYSTEM/APPS/notes.app"), r["entries"].pop(1)),
            "an id that is not its file's": lambda r: r["entries"][0].update(id="tick"),
            # C6: a volume path that is not plain (the red team's D1, D2, D7).
            **{f"a volume path {p!r}": (lambda p: lambda r: r["recipe"].append({"volume_path": p, "source": "build/pc-qemu/lab-hello.txt",
                                                                                "sha256": "78" * 32}))(p)
               for p in ("SYSTEM//APPS/X.APP", "SYSTEM/./X.APP", "SYSTEM/../X.APP", "SYSTEM/APPS/X.APP.", "SYSTEM/APPS/X.APP ", "/X.APP", "X.APP/")},
            "a duplicate removed": lambda r: (r["recipe"].append({"volume_path": "SYSTEM/COPY.ELF", "source": "build/pc-qemu/apps/clock.elf",
                                                                  "sha256": r["recipe"][1]["sha256"]}), r["entries"][0].update(duplicates=[])),
        }
        for name, change in cases.items():
            with self.subTest(name):
                r = self.good()
                change(r)
                self.assertNotEqual(project.check_build_record(r), [], name)

if __name__ == "__main__":
    unittest.main(verbosity=2)
