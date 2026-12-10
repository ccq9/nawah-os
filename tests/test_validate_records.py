#!/usr/bin/env python3
"""Acceptance tests for `project.py validate-records` (OS-EXEC-AR 3.2, section 7.1):
rejects a missing required field, a duplicate id, a missing reference, a dependency cycle,
an illegal state transition and a stale/mismatched evidence verdict; accepts a valid set."""
import atexit, contextlib, copy, functools, unittest.mock, hashlib, importlib.util, io, json, os, re, shutil, signal, subprocess, sys, tempfile, unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TMP = Path(tempfile.mkdtemp(prefix="nawah-validate-"))
atexit.register(shutil.rmtree, TMP, True)  # round 4 (R4-7): removed when the module's tests end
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

# WP-194 round 2 (R2): a fake GitHub API for the gate's reads, in the API's real shapes. Each answer
# is a file of API_BIN when the case froze one (`<key>.json`, `<key>.json.fail` to fail the call);
# otherwise it is derived from TMP as an honest run would state it: the run of a directory naming
# it, completed/success, of its workflow's path, head = the state file's source_revision; its
# publishing job (merge, or mutants) with one manifest notice over TMP's directories of the run
# now. Every call is logged to API_BIN/calls.log. Round 3 (G8): the honest annotation of each run
# is computed once per validation, in-process, by project.py's own functions when fake_api() opens
# (nothing writes a run directory during a validation), not by a project.py process per call; the
# fake is run with -I -S (no site import). API_BIN is removed when the module's tests end (G7).
API_BIN = Path(tempfile.mkdtemp(prefix="nawah-validate-api-"))
atexit.register(shutil.rmtree, API_BIN, True)
REPO_NAME = "ccq9/nawah-os"
(API_BIN / "gh").write_text(f"""#!{sys.executable} -IS
import json, os, pathlib, re, sys
b = pathlib.Path({str(API_BIN)!r}); tmp = pathlib.Path({str(TMP)!r}); repo = pathlib.Path({str(REPO)!r})
a = " ".join(sys.argv[1:])
open(b / "calls.log", "a").write(a + "\\n")
def answer(key, value):
    if (b / (key + ".json.fail")).exists():
        sys.stderr.write("HTTP 404: Not Found\\n"); sys.exit(1)
    p = b / (key + ".json")
    sys.stdout.write(p.read_text() if p.exists() else json.dumps(value() if callable(value) else value)); sys.exit(0)
def workflow(rid):
    for d in sorted((tmp / "evidence").iterdir()):
        try:
            ci = json.loads((d / "run.json").read_text()).get("ci") or {{}}
        except Exception:
            continue
        if str(ci.get("run_id")) == rid:
            return ci.get("workflow")
    return None
m = re.fullmatch(r"api repos/\\{{owner\\}}/\\{{repo\\}}/actions/runs/([0-9]+)/jobs\\?filter=latest&per_page=100&page=([0-9]+)", a)
if m:
    answer(f"jobs-{{m[1]}}", {{"total_count": 1, "jobs": [{{"id": int(m[1]), "name": "mutants" if workflow(m[1]) == "mutants" else "merge", "run_attempt": 1}}] if m[2] == "1" else []}})
m = re.fullmatch(r"api repos/\\{{owner\\}}/\\{{repo\\}}/check-runs/([0-9]+)/annotations\\?per_page=100&page=([0-9]+)", a)
if m:
    def ann():
        auto = b / ("auto-ann-" + m[1] + ".txt")
        if auto.exists():
            value = auto.read_text()
        else:
            import subprocess
            r = subprocess.run([sys.executable, "-I", str(repo / "tools" / "project.py"), "evidence-manifest", "--run", m[1]],
                               env={{**os.environ, "NAWAH_ROOT": str(tmp)}}, capture_output=True, text=True)
            value = r.stdout.strip()
        return [{{"annotation_level": "notice", "title": "ci-evidence-manifest", "message": value}}] if m[2] == "1" else []
    answer(f"ann-{{m[1]}}", ann)
m = re.fullmatch(r"api repos/\\{{owner\\}}/\\{{repo\\}}/actions/runs/([0-9]+)", a)
if m:
    def run():
        st = tmp / "docs" / "project-state.json"
        src = json.loads(st.read_text()).get("source_revision") if st.exists() else None
        path = ".github/workflows/mutants.yml" if workflow(m[1]) == "mutants" else ".github/workflows/verify.yml"
        return {{"status": "completed", "conclusion": "success", "name": workflow(m[1]) or "verify", "path": path, "head_sha": src, "event": "push", "run_attempt": 1,
                "repository": {{"full_name": {REPO_NAME!r}}}, "head_repository": {{"full_name": {REPO_NAME!r}}}, "pull_requests": []}}
    answer(f"run-{{m[1]}}", run)
sys.stderr.write("unexpected gh call: " + a + "\\n"); sys.exit(2)
""")
(API_BIN / "gh").chmod(0o755)

@contextlib.contextmanager
def fake_api():
    """PATH and GH_REPO for one validation (never left in the environment other modules inherit)."""
    saved = {k: os.environ.get(k) for k in ("PATH", "GH_REPO")}
    os.environ["PATH"] = f"{API_BIN}:{saved['PATH'] or '/usr/bin:/bin'}"; os.environ["GH_REPO"] = REPO_NAME
    auto = []
    ev = TMP / "evidence"
    for rid in sorted({f["run_id"] for d in (ev.iterdir() if ev.is_dir() else []) if d.is_dir() and project.RUN_DIR_RE.fullmatch(d.name)
                       for f in [project.run_ci_fields(d)] if f and f["run_id"]}):
        dirs = project.run_dirs_named(rid, ev)
        try:  # what `evidence-manifest --run <rid>` prints; a refusal (a symbolic link) is left to the process
            p = API_BIN / f"auto-ann-{rid}.txt"; p.write_text(project.evidence_manifest(dirs)[1]); auto.append(p)
        except ValueError:
            pass
    try:
        yield
    finally:
        for p in auto:
            p.unlink(missing_ok=True)
        for k, v in saved.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = v

def api_calls():
    p = API_BIN / "calls.log"
    return p.read_text().splitlines() if p.exists() else []

def api_reset():
    for f in API_BIN.iterdir():
        if f.name != "gh": f.unlink()

def api_freeze(key, value):
    (API_BIN / f"{key}.json").write_text(json.dumps(value))

def api_manifest(run_id="4242"):
    """The manifest digest of TMP's directories of run `run_id` now (project.py's own function)."""
    return project.evidence_manifest(project.run_dirs_named(run_id, TMP / "evidence"))[1]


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

def run_dirs():
    """The run directories under TMP/evidence (a name of the run id's form)."""
    ev = TMP / "evidence"
    return sorted(d.name for d in ev.iterdir() if d.is_dir() and project.RUN_DIR_RE.fullmatch(d.name)) if ev.is_dir() else []

class LiveNoTest(dict):
    """Round 5 (R5-3): NO_TEST_DONE for a case's items, each bound to the bytes its record and
    run.json hold when the validator reads them (the jobs-record cases test WP-186's rules, not the
    binding: test_no_test_done_binds_wp05_to_its_one_record_and_its_bytes does)."""
    def __init__(self, paths):
        super().__init__(); self.paths = dict(paths)
    def __contains__(self, k):
        return k in self.paths
    def __iter__(self):
        return iter(self.paths)
    def __getitem__(self, k):
        f = TMP / self.paths[k]
        return (self.paths[k], *(sha(x.read_bytes()) if x.is_file() else None for x in (f, f.parent / "run.json")))

def amend_runs():
    """Round 4 (R4-2): a case's edit of a run directory state_repo's checkpoint commit added is part
    of that commit (the directory as the import added it): the gate refuses a later change there."""
    if (TMP / ".git").exists() and git_in_tmp("log", "-1", "--format=%s") == "checkpoint":
        git_in_tmp("add", "-A", "evidence"); git_in_tmp("commit", "-q", "--amend", "--no-edit")

def commit_but_runs(msg):
    """Commit the tree of TMP but its run directories (the code commit the CI run ran on); returns it."""
    git_in_tmp("add", "-A")
    runs = run_dirs()
    if runs:
        git_in_tmp("rm", "-r", "-q", "--cached", "--ignore-unmatch", *[f"evidence/{n}" for n in runs])
    git_in_tmp("commit", "-q", "--allow-empty", "-m", msg)
    return git_in_tmp("rev-parse", "HEAD")

def bind_runs(rev, names=None):
    """WP-194 (B1): the run directories (all, or `names`) become runs of commit `rev`: ci.head_sha
    and the receipt's head_sha, as an import of the CI run of `rev` leaves them."""
    for n in run_dirs() if names is None else names:
        d = TMP / "evidence" / n
        for f, key in (("run.json", "ci"), ("import.json", None)):
            try:
                data = json.loads((d / f).read_text())
            except (OSError, ValueError):
                continue
            target = data.get(key) if key else data
            if isinstance(target, dict) and "head_sha" in target:
                target["head_sha"] = rev
                (d / f).write_text(json.dumps(data))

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
        # WP-194: the records committed without the run directories, which an import of the CI run
        # of that commit then adds, bound to it (B1); the checkpoint names that commit.
        git_in_tmp("init", "-q"); rev = commit_but_runs("checkpoint"); bind_runs(rev)
        state_file(current_task=pos["current_task"], next_action=pos["next_action"], source_revision=rev)
        with fake_api():  # WP-194 round 2: the gate reads the runs it binds through the API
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
        with contextlib.redirect_stdout(out), checkpointed("--gate" in args), fake_api():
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

    # WP-195 (the owner's control 3): the governing files (the two workflows, the judge and the
    # readers it runs) are inputs of every verdict. One byte changed in any of them stales the
    # verdict; a 1.1.0 verdict that does not name one of them is "inputs lack <path>", under the
    # stale rule's own policy (round 2, T3: verify re-runs every evidenced test but the four of
    # STALE_WARN_TESTS before its strict step): a warning in plain validation, an error under
    # --strict but a warning there for the four, an error under --gate for every test.
    def governing_records(self, test_id, omit=()):
        omit = (omit,) if isinstance(omit, str) else tuple(omit)
        fresh_evidence(); r = base_records()
        if test_id != "TST-M0-001":
            t = copy.deepcopy(r["tests"][0]); t["id"] = test_id; t["stale_policy"] = "warn"
            r["tests"].append(t)
        write_all(r)
        for g in project.GOVERNING_INPUTS:
            (TMP / g).parent.mkdir(parents=True, exist_ok=True); (TMP / g).write_text(f"governing {g}\n")
        self.addCleanup(shutil.rmtree, TMP / "tools", True); self.addCleanup(shutil.rmtree, TMP / ".github", True)
        ev = make_imported_evidence(test_id)
        d = TMP / ev; v = json.loads((d / "verdict.json").read_text())
        for g in project.GOVERNING_INPUTS:
            if g not in omit:
                v["inputs"][g] = sha((TMP / g).read_bytes())
        v["inputs_digest"] = sha("\n".join(f"{k}={x}" for k, x in sorted(v["inputs"].items())).encode())
        (d / "verdict.json").write_text(json.dumps(v)); (d / "digests.json").write_text(json.dumps(v["inputs"]))
        t = next(t for t in r["tests"] if t["id"] == test_id)
        t["verdict"] = "PASS"; t["evidence_refs"] = [ev]
        write_all(r)
        return ev

    def mode_lines(self, mode):
        rc, out = self.cli(*([mode] if mode else []))
        return rc, out, [l for l in out.splitlines() if l.startswith("ERROR")], [l for l in out.splitlines() if l.startswith("WARN")]

    def test_the_governing_list_names_the_workflows_the_judge_and_its_readers(self):
        self.assertEqual(tuple(project.GOVERNING_INPUTS),
                         (".github/workflows/verify.yml", ".github/workflows/mutants.yml", "tools/project.py",
                          "tools/screen.py", "tools/transcript.py", "tools/fat32.py", "tools/schemas_gen.py", "tools/text_check.py"))
        for g in project.GOVERNING_INPUTS:
            self.assertTrue((REPO / g).is_file(), g)

    def test_a_byte_changed_in_a_governing_file_stales_the_verdict_in_each_mode(self):
        self.assertGreaterEqual(len(project.GOVERNING_INPUTS), 2)
        for g in project.GOVERNING_INPUTS:
            with self.subTest(path=g):
                ev = self.governing_records("TST-M0-001")
                rc, out, errors, warns = self.mode_lines("--gate")
                self.assertEqual(rc, 0, out)  # the control: every governing file named, none changed
                data = (TMP / g).read_bytes(); (TMP / g).write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
                want = f"evidence {ev}: inputs changed since verdict ({g})"
                rc, out, errors, warns = self.mode_lines(None)
                self.assertEqual(rc, 0, out); self.assertTrue(any(want in l for l in warns), out)
                for mode in ("--strict", "--gate"):
                    rc, out, errors, warns = self.mode_lines(mode)
                    self.assertEqual(rc, 50, mode + "\n" + out); self.assertTrue(any(want in l for l in errors), mode + "\n" + out)

    def test_a_verdict_that_lacks_a_governing_file_is_refused_under_strict_and_gate(self):
        self.assertGreaterEqual(len(project.GOVERNING_INPUTS), 2)
        for g in project.GOVERNING_INPUTS:
            with self.subTest(path=g):
                ev = self.governing_records("TST-M0-001", omit=g)
                want = f"evidence {ev}: inputs lack {g} (governing files, WP-195); needs a re-run"
                rc, out, errors, warns = self.mode_lines(None)
                self.assertEqual(rc, 0, out); self.assertTrue(any(want in l for l in warns), out)
                for mode in ("--strict", "--gate"):
                    rc, out, errors, warns = self.mode_lines(mode)
                    self.assertEqual(rc, 50, mode + "\n" + out); self.assertTrue(any(want in l for l in errors), mode + "\n" + out)

    def test_a_verdict_naming_no_governing_file_is_refused_under_strict_and_gate(self):
        # Round 2, T4 (the red team's B2): the state of every verdict committed before WP-195.
        ev = self.governing_records("TST-M0-001", omit=project.GOVERNING_INPUTS)
        want = f"evidence {ev}: inputs lack {', '.join(project.GOVERNING_INPUTS)} (governing files, WP-195); needs a re-run"
        for mode in ("--strict", "--gate"):
            rc, out, errors, warns = self.mode_lines(mode)
            self.assertEqual(rc, 50, mode + "\n" + out); self.assertTrue(any(want in l for l in errors), mode + "\n" + out)

    def test_a_hand_rewritten_governing_digest_is_refused_by_the_runs_manifest(self):
        # Round 2, T5 (the red team's B1): the judge changed after the run, then the current digest
        # written into verdict.json by hand and inputs_digest recomputed. The staleness check is
        # blind to it; the gate's manifest of the run (WP-194 round 2: it covers verdict.json) is
        # not. Fixed git dates: both validations commit the same tree, so the same checkpoint.
        self.addCleanup(api_reset)
        dates = {"GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z"}
        ev = self.governing_records("TST-M0-001")
        g = "tools/project.py"; (TMP / g).write_bytes((TMP / g).read_bytes() + b"#edited judge\n")
        api_reset()
        with unittest.mock.patch.dict(os.environ, dates):
            rc, out, errors, warns = self.mode_lines("--gate")
        self.assertEqual(rc, 50, out)  # the honest verdict: stale
        self.assertTrue(any(f"evidence {ev}: inputs changed since verdict ({g})" in l for l in errors), out)
        genuine = api_manifest()  # what the run's job annotated over its directories as committed
        api_freeze("ann-4242", [{"annotation_level": "notice", "title": "ci-evidence-manifest", "message": genuine}])
        d = TMP / ev; v = json.loads((d / "verdict.json").read_text()); v["inputs"][g] = sha((TMP / g).read_bytes())
        v["inputs_digest"] = sha("\n".join(f"{k}={x}" for k, x in sorted(v["inputs"].items())).encode())
        (d / "verdict.json").write_text(json.dumps(v)); (d / "digests.json").write_text(json.dumps(v["inputs"]))
        with unittest.mock.patch.dict(os.environ, dates):
            rc, out, errors, warns = self.mode_lines("--gate")
        self.assertEqual(rc, 50, out)
        self.assertNotIn("inputs changed since verdict", out)
        self.assertIn(f"ERROR run/4242: the committed directories of run 4242 (1) have manifest {api_manifest()}, the run's job 'merge' (id 4242) annotated {genuine}", out.splitlines(), out)

    # Round 2, T7: `validate-records --this-run`, mutants.yml's last check alone: the staleness
    # kinds (inputs changed, inputs lack and, since the option's first real run on 2026-11-30, an
    # oracle changed since the verdict) are errors for a verdict of this CI run's own checkout
    # (run.json's ci names this run's id, attempt and commit, and no import.json) and warnings for
    # the committed rest; every other error of --strict stays one; refused with --gate.
    NATIVE = {"GITHUB_ACTIONS": "true", "GITHUB_RUN_ID": "777", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "c" * 40}

    def this_run_records(self):
        fresh_evidence(); r = base_records()
        t2 = copy.deepcopy(r["tests"][0]); t2["id"] = "TST-M0-002"; r["tests"].append(t2)
        r["requirements"][0]["test_ids"].append("TST-M0-002")
        write_all(r)
        old = make_imported_evidence("TST-M0-001")
        (TMP / "docs" / "NATIVE.md").write_text("native input\n")
        new = make_imported_evidence("TST-M0-002", name="20260102T000000Z-cccccccc-001", input_rel="docs/NATIVE.md")
        (TMP / new / "import.json").unlink()
        run = json.loads((TMP / new / "run.json").read_text())
        run["ci"].update(run_id="777", run_attempt=1, sha="c" * 40, head_sha="c" * 40, workflow="mutants")
        (TMP / new / "run.json").write_text(json.dumps(run))
        for t, ev in zip(r["tests"], (old, new)):
            t["verdict"] = "PASS"; t["evidence_refs"] = [ev]
        write_all(r); (TMP / "docs" / "NATIVE.md").write_text("native input\n")
        return r, old, new

    def this_run(self, *args):
        with unittest.mock.patch.dict(os.environ, self.NATIVE):
            return self.cli(*args)

    def test_this_run_judges_staleness_of_its_own_evidence_alone(self):
        r, old, new = self.this_run_records()
        self.assertEqual(self.this_run("--this-run")[0], 0)  # the control
        (TMP / "docs" / "ENVIRONMENT.md").write_text("changed")  # the committed verdict goes stale
        rc, out = self.this_run("--this-run")
        self.assertEqual(rc, 0, out)
        self.assertTrue(any(l.startswith("WARN") and f"evidence {old}: inputs changed since verdict" in l for l in out.splitlines()), out)
        rc, out = self.this_run("--strict")
        self.assertEqual(rc, 50, out)
        (TMP / "docs" / "NATIVE.md").write_text("changed too")  # this run's own verdict goes stale
        rc, out = self.this_run("--this-run")
        self.assertEqual(rc, 50, out)
        self.assertTrue(any(l.startswith("ERROR") and f"evidence {new}: inputs changed since verdict" in l for l in out.splitlines()), out)

    def test_this_run_judges_a_changed_oracle_of_its_own_evidence_alone(self):
        # The option's first real run (mutants run 46336517456 on 9ed0b88436, 2026-11-30) failed on its
        # one error, `ERROR tests/TST-M6-MUTANTS: oracle differs from the one its evidence ran with
        # (evidence/20261129T132757Z-d5660332-001-g); re-run the test`: a gate that run does not run,
        # its committed verdict of an older oracle. An oracle changed since a verdict is a staleness
        # kind as well: this run's to answer for its own evidence, a warning for a committed verdict
        # it did not re-run (verify's strict step and the gate judge that one).
        def older_oracle(ev):
            v = json.loads((TMP / ev / "verdict.json").read_text())
            v["oracle"] = "the oracle this verdict ran with, changed since"
            (TMP / ev / "verdict.json").write_text(json.dumps(v))

        def line(tid, ev):
            return f"tests/{tid}: oracle differs from the one its evidence ran with ({ev}); re-run the test"

        r, old, new = self.this_run_records()
        older_oracle(old)  # the committed verdict
        rc, out = self.this_run("--this-run")
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN " + line("TST-M0-001", old), out.splitlines(), out)
        rc, out = self.this_run("--strict")
        self.assertEqual(rc, 50, out)
        self.assertIn("ERROR " + line("TST-M0-001", old), out.splitlines(), out)
        older_oracle(new)  # this run's own verdict
        rc, out = self.this_run("--this-run")
        self.assertEqual(rc, 50, out)
        self.assertEqual([l for l in out.splitlines() if l.startswith("ERROR")], ["ERROR " + line("TST-M0-002", new)], out)

    def test_this_run_takes_as_its_own_no_imported_directory_and_no_other_attempt(self):
        # WP-194 round 3 (G6, the audit's probes P7 and P8): a directory with an import.json, or
        # whose ci.run_attempt is not GITHUB_RUN_ATTEMPT, is not this run's own: its stale verdict
        # stays a warning under --this-run (other rules may refuse it; this line is the staleness').
        def stale_line(out):
            return [l.split(" ", 1)[0] for l in out.splitlines() if f"evidence {new}: inputs changed since verdict" in l]
        for label in ("control", "an import.json", "another attempt"):
            with self.subTest(label):
                r, old, new = self.this_run_records()
                (TMP / "docs" / "NATIVE.md").write_text("changed too")
                env = dict(self.NATIVE)
                if label == "an import.json":
                    (TMP / new / "import.json").write_text(json.dumps({"ci_run_id": "777", "conclusion": "success", "head_sha": "c" * 40, "event": "push", "run_attempt": 1,
                                                                      "workflow": "mutants", "evidence_branch_commit": "b" * 40, "imported_at": "2026-01-01T00:00:00Z",
                                                                      "importer": {"worker": "verification-runner", "identity": "x"}}))
                if label == "another attempt":
                    env["GITHUB_RUN_ATTEMPT"] = "2"
                with unittest.mock.patch.dict(os.environ, env):
                    rc, out = self.cli("--this-run")
                self.assertEqual(stale_line(out), ["ERROR"] if label == "control" else ["WARN"], out)

    def test_this_run_keeps_every_other_strict_error(self):
        r, old, new = self.this_run_records()
        r["tests"][0]["verdict"] = "FAIL"; write_all(r)
        rc, out = self.this_run("--this-run")
        self.assertEqual(rc, 50, out)
        self.assertIn(f"registry verdict FAIL != evidence verdict PASS ({old})", out)

    def test_this_run_is_refused_with_the_gate(self):
        rc, out = self.cli("--this-run", "--gate")
        self.assertEqual(rc, 2, out)
        self.assertIn("validate-records: --this-run is mutants.yml's check and is refused with --gate", out)

    def test_an_older_gate_lacking_a_governing_file_warns_under_strict_and_fails_the_gate(self):
        for test_id in project.STALE_WARN_TESTS[:2]:
            with self.subTest(test_id=test_id):
                ev = self.governing_records(test_id, omit="tools/project.py")
                want = f"evidence {ev}: inputs lack tools/project.py"
                rc, out, errors, warns = self.mode_lines("--strict")
                self.assertEqual(rc, 0, out); self.assertTrue(any(want in l for l in warns), out)
                rc, out, errors, warns = self.mode_lines("--gate")
                self.assertEqual(rc, 50, out); self.assertTrue(any(want in l for l in errors), out)

    def test_a_legacy_run_is_asked_for_the_governing_files_only_by_the_gate(self):
        # A 1.0.0 run (no receipt) is the legacy class: --strict keeps it an aggregated warning
        # (ADR-0026) and does not ask it; --gate refuses it whole, and asks it too.
        ev = self.governing_records("TST-M0-001", omit="tools/screen.py")
        as_legacy_run(ev)
        rc, out, errors, warns = self.mode_lines("--strict")
        self.assertEqual(rc, 0, out); self.assertNotIn("inputs lack", out)
        rc, out, errors, warns = self.mode_lines("--gate")
        self.assertEqual(rc, 50, out); self.assertTrue(any(f"evidence {ev}: inputs lack tools/screen.py" in l for l in errors), out)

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

    def two_items_citing_jobs(self, refs=JOBS, test_ids=((), ()), exempt=True):
        """WP-00 and WP-01 done, each citing its own ref; TST-M0-001 PASS on an imported run. Round 4
        (R4-3): the two items stand for WP-05, the one item NO_TEST_DONE admits, unless a case
        patches the constant back."""
        if exempt:
            self.enterContext(unittest.mock.patch.object(project, "NO_TEST_DONE", LiveNoTest(zip(("WP-00", "WP-01"), refs))))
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
        # WP-194 (C2): a close on a plain file is a strict error too
        self.assert_modes(50, "ERROR work-items/WP-01: done on evidence evidence/note.txt, a file, not a run directory", modes=("--strict",))
        self.assert_modes(0, None, modes=(None,))

    def test_strict_refuses_a_done_item_naming_no_test_on_a_run_directory(self):
        # WP-194 round 3 (G4 e): an item with no test of its own has no test to be a run of; its CI
        # jobs record (WP-186's type, WP-05's on the real records) stays accepted.
        r = self.two_items_citing_jobs()
        ref = r["tests"][0]["evidence_refs"][0]
        r["work-items"][1]["evidence_refs"] = [ref]; write_all(r)
        with unittest.mock.patch.object(project, "NO_TEST_DONE", LiveNoTest({"WP-00": self.JOBS[0], "WP-01": ref})):  # its own-test rule alone
            rc, errors, out = self.strict_lines()
        self.assertEqual(rc, 50, out)
        self.assertEqual(errors, [f"ERROR work-items/WP-01: done on evidence {ref}, a run of TST-M0-001, not one of its tests []"], out)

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
                self.assert_modes(50, f"ERROR work-items/WP-01: done on evidence {rel}, a file, not a run directory", modes=("--strict",))  # WP-194 (C2)
                self.assert_modes(0, None, modes=(None,))
                shutil.rmtree(TMP / "evidence" / "x", True); shutil.rmtree(TMP / "evidence" / "ci", True)

    def test_gate_refuses_a_ci_jobs_record_of_an_item_naming_a_test(self):
        # A jobs record carries no test id, verdict or digests: it cannot stand for a named test.
        for which in (0, 1):
            with self.subTest(item=which):
                tids = [(), ()]; tids[which] = ("TST-M0-001",)
                self.two_items_citing_jobs(test_ids=tids)
                self.assert_modes(50, f"ERROR work-items/WP-0{which}: evidence {self.JOBS[which]} is a file, not a run directory", modes=("--gate",))
                self.assert_modes(50, f"ERROR work-items/WP-0{which}: done on evidence {self.JOBS[which]}, a file, not a run directory", modes=("--strict",))  # WP-194 (C2)
                self.assert_modes(0, None, modes=(None,))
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
            errors = [l for l in out.splitlines() if l.startswith("ERROR")]
            # round 5 (R5-1): the newer run is of source_revision too (the scratch checkpoint binds every run), so it binds its test
            bound = [l for l in errors if re.fullmatch(r"ERROR tests/TST-M0-001: evidence/20260103T000000Z-eeeeeeee-001 is the newest run of source_revision [0-9a-f]{8} "
                                                        r"of this test \(verdict FAIL\); the record says PASS on \[.*\]", l)]
            self.assertEqual(len(bound), 1, out)
            self.assertEqual([l for l in errors if l not in bound],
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

    def state_repo(self, *later, closed=False, old_run=None):
        """A scratch git repository at TMP: commit 1 the records (the code commit the CI run ran on;
        with `old_run`, a run directory of that name too), commit 2 the run directories the import
        adds, bound to commit 1 (WP-194, B1), and the state file at commit 1 (as a checkpoint writes
        HEAD before its own commit), then one commit per entry of `later` (paths -> text). closed:
        WP-00 done on TST-M0-001's run, M0 passed on TST-M0-002's. Returns commit 1."""
        self.addCleanup(shutil.rmtree, TMP / ".git", True)
        self.addCleanup(lambda: [p.unlink() for p in (TMP / "docs" / "project-state.json",) if p.exists()])
        if (TMP / ".git").exists(): shutil.rmtree(TMP / ".git")
        r = self.two_passing_tests()
        if closed:
            r["work-items"][0].update(status="done", status_history=["planned", "active", "done"], evidence_refs=[f"evidence/{self.A1}"])
            r["stages"][0].update(gate_status="passed", gate_evidence_refs=[f"evidence/{self.A2}"])
            write_all(r)
        policy("5. **الترتيب:** WP-00."); state_file()
        git_in_tmp("init", "-q")
        if old_run:
            make_imported_evidence("TST-M0-001", verdict="FAIL", name=old_run)
        first = commit_but_runs("records")
        if old_run:
            git_in_tmp("add", "-f", f"evidence/{old_run}"); git_in_tmp("commit", "-q", "--amend", "--no-edit")
            first = git_in_tmp("rev-parse", "HEAD")
        bind_runs(first, [n for n in run_dirs() if n != old_run])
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
            first = self.state_repo({"docs/tests.json": reformatted("tests.json")}, {project.AUTOMATION_LOG: "n", "docs/stages.json": reformatted("stages.json")})
            no_error_but_gate(0, None)
            # the record files by name: docs/<n>.json for the validator's RECORD_FILES and SINGLE_FILES
            self.state_repo({"docs/hardware.json": json.dumps({"schema_version": SV, "records": []}),
                             "docs/automation.json": (REPO / "docs" / "automation.json").read_text(encoding="utf-8")})
            no_error_but_gate(0, None)
        for code in ("tools/x.py", "docs/PLAN.md", "docs/schemas/extra.json", "README.md", "docs/history-rebase-map.json", "docs/other.json",
                     "evidence.py", "evidencex/a.txt"):
            with self.subTest(code=code):
                # the commit's first path is a record file, so a check of the first path alone passes it
                first = self.state_repo({"docs/tests.json": reformatted("tests.json"), project.AUTOMATION_LOG: "n", code: "x"})
                head = git_in_tmp("rev-parse", "HEAD")
                no_error_but_gate(50, f"ERROR project-state: source_revision {first[:8]} is behind HEAD {head[:8]} by a change outside new run directories, the automation log and the record files: {code}")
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
            no_error_but_gate(50, "ERROR project-state: an uncommitted change outside new run directories, the automation log and the record files: tools/z.py (the gate checks a committed state)")
        def code_in_first_commit(path):
            (TMP / path).parent.mkdir(parents=True, exist_ok=True); (TMP / path).write_text("x")
            self.addCleanup(lambda p=TMP / path: p.unlink() if p.is_file() else None)
        with self.subTest("a staged rename of a code path into evidence/"):
            code_in_first_commit("tools/x.py"); self.state_repo()
            (TMP / "evidence" / "20260109T000000Z-00000000-001").mkdir(parents=True, exist_ok=True)
            git_in_tmp("mv", "tools/x.py", "evidence/20260109T000000Z-00000000-001/x.py")
            no_error_but_gate(50, "ERROR project-state: an uncommitted change outside new run directories, the automation log and the record files: tools/x.py (the gate checks a committed state)")
        with self.subTest("a committed rename of a code path into evidence/"):
            code_in_first_commit("tools/x.py"); first = self.state_repo()
            (TMP / "evidence" / "20260109T000000Z-00000000-001").mkdir(parents=True, exist_ok=True)
            git_in_tmp("mv", "tools/x.py", "evidence/20260109T000000Z-00000000-001/x.py"); git_in_tmp("commit", "-q", "-m", "rename")
            head = git_in_tmp("rev-parse", "HEAD")
            no_error_but_gate(50, f"ERROR project-state: source_revision {first[:8]} is behind HEAD {head[:8]} by a change outside new run directories, the automation log and the record files: tools/x.py")
        with self.subTest("a tracked file under state/, committed and uncommitted alike"):
            code_in_first_commit("state/s.json"); first = self.state_repo()
            (TMP / "state" / "s.json").write_text("y")
            no_error_but_gate(50, "ERROR project-state: an uncommitted change outside new run directories, the automation log and the record files: state/s.json (the gate checks a committed state)")
            git_in_tmp("commit", "-q", "-am", "state")
            head = git_in_tmp("rev-parse", "HEAD")
            no_error_but_gate(50, f"ERROR project-state: source_revision {first[:8]} is behind HEAD {head[:8]} by a change outside new run directories, the automation log and the record files: state/s.json")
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
            no_error_but_gate(50, "ERROR project-state: an uncommitted change outside new run directories, the automation log and the record files: newdir/a.py (the gate checks a committed state)")
        for name in ("HEAD", "side"):
            with self.subTest(source_revision=name):
                # a name, not a commit id: it would move with the tree it is to vouch for
                self.state_repo(); git_in_tmp("branch", "side")
                st = json.loads((TMP / "docs" / "project-state.json").read_text())
                state_file(**{**st, "source_revision": name})
                no_error_but_gate(50, f"ERROR project-state: source_revision {name[:8]} is not a commit this repository holds (a shallow clone?): the gate fails closed")

    # WP-194 (B1, the owner's control 2): a verdict a passed stage or a done item rests on is a run
    # of source_revision, read from run.json ci.head_sha.
    def gate_lines(self):
        rc, out = self.cli("--gate")
        return rc, [l for l in out.splitlines() if l.startswith("ERROR")], out

    def rehead(self, name, head=None, sha_=None, **ci):
        d = TMP / "evidence" / name
        run = json.loads((d / "run.json").read_text()); imp = json.loads((d / "import.json").read_text())
        if head is not None:
            run["ci"]["head_sha"] = head; imp["head_sha"] = head
        if sha_ is not None:
            run["ci"]["sha"] = sha_
        run["ci"].update(ci); imp.update({k: v for k, v in ci.items() if k == "workflow"}); imp["event"] = run["ci"]["event"]
        (d / "run.json").write_text(json.dumps(run)); (d / "import.json").write_text(json.dumps(imp))
        amend_runs()

    # WP-196 (D2, D3; the red team's rt2, rt3, rt4): the gate asks of a cited run what the import asks.
    N51 = "20260102T000002Z-51515151-001"

    def add_run_5151(self, attempt=1, extra=None):
        """A directory of run 5151 added by hand in a records commit (TST-M0-001 PASS, a copy of A1
        with a hand-written import.json), cited by TST-M0-001 and WP-00."""
        src, d = TMP / "evidence" / self.A1, TMP / "evidence" / self.N51
        shutil.copytree(src, d)
        for f, fn in (("run.json", lambda x: x["ci"].update(run_id="5151", run_attempt=attempt)), ("verdict.json", lambda x: x.update(run_id=self.N51)),
                      ("import.json", lambda x: x.update(ci_run_id="5151", run_attempt=attempt, event="push"))):
            x = json.loads((d / f).read_text()); fn(x); (d / f).write_text(json.dumps(x))
        for name, data in (extra or {}).items():
            (d / name).write_bytes(data)
        self.edit("tests", lambda by, _: by["TST-M0-001"].update(evidence_refs=[f"evidence/{self.N51}"]))
        self.edit("work-items", lambda by, _: by["WP-00"].update(evidence_refs=[f"evidence/{self.N51}"]))
        git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records: a directory of run 5151 by hand")

    def run_5151(self, attempt=1, **over):
        api_freeze("run-5151", {"status": "completed", "conclusion": "success", "name": "verify", "path": ".github/workflows/verify.yml",
                                "head_sha": json.loads((TMP / "docs" / "project-state.json").read_text())["source_revision"], "event": "push",
                                "run_attempt": attempt, "repository": {"full_name": REPO_NAME}, "head_repository": {"full_name": REPO_NAME},
                                "pull_requests": [], **over})

    # WP-198 (the auditor): the gate's control for the event rule. A cited run of source_revision
    # that GitHub's API answers as workflow_dispatch passes the gate; the same run answered as
    # pull_request is refused by the event rule's line. A control: it adds no code and passes at
    # once; under M897 (the gate's event rule removed) its pull_request half fails.
    def test_gate_takes_a_dispatched_run_and_refuses_the_same_run_as_pull_request(self):
        self.addCleanup(api_reset)
        with self.subTest("workflow_dispatch: 0 errors"):
            self.state_repo(closed=True); api_reset(); self.add_run_5151(); self.run_5151(event="workflow_dispatch")
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("the same run as pull_request: refused by the event rule"):
            self.state_repo(closed=True); api_reset(); self.add_run_5151(); self.run_5151(event="pull_request")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn("ERROR run/5151: run 5151 is a pull_request run: push and workflow_dispatch runs alone are taken "
                          "(their workflow file is the one at the run's head)", errors, out)

    def test_gate_refuses_a_cited_run_the_import_refuses(self):
        self.addCleanup(api_reset)
        w = "ERROR run/5151: "
        with self.subTest("control: a push run of source_revision, one attempt"):
            self.state_repo(closed=True); api_reset(); self.add_run_5151(); self.run_5151()
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("(a) a pull_request run (rt2)"):
            self.state_repo(closed=True); api_reset(); self.add_run_5151(); self.run_5151(event="pull_request", pull_requests=[{"base": {"sha": "d" * 40}}])
            rc, errors, out = self.gate_lines()
            line = "run 5151 is a pull_request run: push and workflow_dispatch runs alone are taken (their workflow file is the one at the run's head)"
            self.assertEqual(rc, 50, out); self.assertIn(w + line, errors, out)
            with fake_api():
                self.assertEqual(project.event_refusal("5151", project.github_run("5151")[0]), line)
        with self.subTest("(b) a run of another repository"):
            self.state_repo(closed=True); api_reset(); self.add_run_5151(); self.run_5151(repository={"full_name": "evil/fork"})
            rc, errors, out = self.gate_lines()
            line = f"run 5151 is of repository 'evil/fork', not {REPO_NAME!r}"
            self.assertEqual(rc, 50, out); self.assertIn(w + line, errors, out)
            with fake_api():
                self.assertEqual(project.run_origin_refusal("5151", project.github_run("5151")[0]), (project.E_VALIDATION, line))
        with self.subTest("(c) a job of another attempt (rt3)"):
            self.state_repo(closed=True); api_reset(); self.add_run_5151(attempt=2); self.run_5151(attempt=2)
            rc, errors, out = self.gate_lines()
            line = "job 'merge' (id 5151) is of attempt 1, the run is at attempt 2: a partial re-run mixes attempts"
            self.assertEqual(rc, 50, out); self.assertIn(w + line, errors, out)
            with fake_api():
                self.assertEqual(project.attempt_refusal("5151", project.github_run("5151")[0]), line)
        with self.subTest("(d) a directory whose ci.run_attempt is not the run's"):
            self.state_repo(closed=True); api_reset(); self.add_run_5151(attempt=2); self.run_5151()
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(w + f"{self.N51}: run.json ci.run_attempt '2', the run is at attempt 1", errors, out)
        with self.subTest("a cited directory holding a path with a control character (rt4) fails the gate closed"):
            self.state_repo(closed=True); api_reset(); self.add_run_5151(extra={"a\nb.log": b"z"}); self.run_5151()
            d = TMP / "evidence" / self.N51
            published = sha("".join(sorted(f"{d.name}/{f.relative_to(d).as_posix()} {sha(f.read_bytes())}\n" for f in d.rglob("*")
                                            if f.is_file() and f.relative_to(d).as_posix() != "import.json")).encode())
            api_freeze("ann-5151", [{"annotation_level": "notice", "title": "ci-evidence-manifest", "message": published}])
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(w + f"the manifest of the committed directories of run 5151 cannot be computed: {self.N51}/'a\\nb.log' holds a character below 0x20 "
                          "(a run directory's paths are printable): the gate fails closed", errors, out)

    def test_gate_refuses_a_bound_run_of_another_head_than_source_revision(self):
        with self.subTest("control: a done item and a passed stage on runs of source_revision"):
            self.state_repo(closed=True)
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        other = "b" * 40
        for name, wheres in ((self.A1, ("tests/TST-M0-001", "work-items/WP-00")), (self.A2, ("stages/M0", "tests/TST-M0-002"))):
            with self.subTest(run=name):
                first = self.state_repo(closed=True)
                self.rehead(name, head=other)
                rc, errors, out = self.gate_lines()
                self.assertEqual(rc, 50, out)
                for where in wheres:
                    self.assertIn(f"ERROR {where}: evidence evidence/{name} is a run of bbbbbbbb, not of source_revision {first[:8]} "
                                  "(a verdict a passed stage or a done item rests on is of the checkpointed commit)", errors, out)
                self.assert_modes(0, None, modes=("--strict", None))
        with self.subTest("a run no passed stage or done item rests on is not bound"):
            self.state_repo()
            self.rehead(self.A1, head=other)
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)

    def test_gate_reads_the_head_sha_of_dispatched_and_mutants_runs(self):
        # WP-196: a pull_request run is refused by its event (test_gate_refuses_a_cited_run_the_import_refuses);
        # the gate still binds run.json ci.head_sha, never ci.sha
        with self.subTest("a dispatched run: ci.sha another commit, ci.head_sha = source_revision"):
            self.state_repo(closed=True)
            self.rehead(self.A1, sha_="c" * 40, event="workflow_dispatch", ref="refs/heads/x")
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("a dispatched run whose ci.sha is source_revision but whose ci.head_sha is not"):
            first = self.state_repo(closed=True)
            self.rehead(self.A1, head="c" * 40, sha_=first, event="workflow_dispatch", ref="refs/heads/x")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR tests/TST-M0-001: evidence evidence/{self.A1} is a run of cccccccc, not of source_revision {first[:8]} "
                          "(a verdict a passed stage or a done item rests on is of the checkpointed commit)", errors, out)
        with self.subTest("a mutants run dispatched on source_revision (event workflow_dispatch, sha = head_sha)"):
            first = self.state_repo(closed=True)
            self.rehead(self.A2, sha_=first, workflow="mutants", event="workflow_dispatch", ref="refs/heads/x")
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)

    # WP-194 (B2): between source_revision and HEAD, and in the working tree, only new run
    # directories, the automation log and the record files by name; each other path its own case.
    def test_gate_refuses_each_path_outside_what_an_import_and_a_checkpoint_write(self):
        old = "20251201T000000Z-0ddba11-001"
        refused = ("kernel/src/x.rs", "tests/test_x.py", ".github/workflows/verify.yml", "docs/contracts/x.md", "docs/PLAN-REVERSE.md",
                   "docs/LATER.md", "docs/policies/team-methodology.md", "evidence/ci/1/jobs.json", "evidence/notes/n.txt",
                   "evidence/automation/other.jsonl", f"evidence/{old}/stdout.log", f"evidence/{old}/extra.txt",
                   "evidencex/20260101T000000Z-abc-001/a.txt", "evidence/20260101T000000Z-abc-001x/a.txt")
        for path in refused:
            for how in ("committed", "uncommitted"):
                with self.subTest(path=path, how=how):
                    if (TMP / path).is_file(): (TMP / path).unlink()  # the committed round's file, left until the case ends
                    first = self.state_repo(*([{path: "x"}] if how == "committed" else []), closed=True, old_run=old)
                    if how == "uncommitted":
                        (TMP / path).parent.mkdir(parents=True, exist_ok=True); (TMP / path).write_text("x")
                        self.addCleanup(lambda p=TMP / path: p.unlink() if p.is_file() else None)
                    head = git_in_tmp("rev-parse", "HEAD")
                    rc, errors, out = self.gate_lines()
                    self.assertEqual(rc, 50, out)
                    line = (f"ERROR project-state: source_revision {first[:8]} is behind HEAD {head[:8]} by a change outside new run directories, "
                            f"the automation log and the record files: {path}") if how == "committed" else (
                            f"ERROR project-state: an uncommitted change outside new run directories, the automation log and the record files: {path} "
                            "(the gate checks a committed state)")
                    self.assertIn(line, errors, out)
        with self.subTest("an old run directory removed"):
            first = self.state_repo(closed=True, old_run=old)
            git_in_tmp("rm", "-r", "-q", f"evidence/{old}"); git_in_tmp("commit", "-q", "-m", "drop an old run")
            head = git_in_tmp("rev-parse", "HEAD")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR project-state: source_revision {first[:8]} is behind HEAD {head[:8]} by a change outside new run directories, "
                          f"the automation log and the record files: evidence/{old}/command.txt", errors, out)

    def test_gate_passes_import_checkpoint_records_commit_and_breaks_on_one_more_code_line(self):
        def rewritten(name):
            return lambda: json.dumps(json.loads((TMP / "docs" / name).read_text()), indent=2)
        hardware = json.dumps({"schema_version": SV, "records": []})
        records = {"docs/tests.json": rewritten("tests.json"), "docs/work-items.json": rewritten("work-items.json"),
                   "docs/stages.json": rewritten("stages.json"), "docs/requirements.json": rewritten("requirements.json"),
                   "docs/hardware.json": hardware, project.AUTOMATION_LOG: '{"event": "checkpoint"}\n'}
        with self.subTest("import -> checkpoint -> a records-only commit"):
            self.state_repo(records, closed=True, old_run="20251201T000000Z-0ddba11-001")
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("then one commit touching a code line"):
            first = self.state_repo(records, {"tools/x.py": "y = 1\n"}, closed=True)
            head = git_in_tmp("rev-parse", "HEAD")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR project-state: source_revision {first[:8]} is behind HEAD {head[:8]} by a change outside new run directories, "
                          "the automation log and the record files: tools/x.py", errors, out)

    # WP-194 (C2): under --strict, not only --gate, a done item's and a passed stage's evidence is
    # a run directory holding verdict PASS of a test the records hold; WP-186's CI jobs record of an
    # item naming no test stays accepted as WP-186 defined it.
    def closed_on(self, wi_refs=None, stage_refs=None, wi_tests=("TST-M0-001",)):
        fresh_evidence(); r = base_records(); write_all(r)
        ref = make_imported_evidence("TST-M0-001")
        r["tests"][0].update(verdict="PASS", evidence_refs=[ref])
        if wi_refs is not None:
            r["work-items"][0].update(status="done", status_history=["planned", "active", "done"], evidence_refs=[ref if x == "RUN" else x for x in wi_refs],
                                      test_ids=list(wi_tests))
        if stage_refs is not None:
            r["stages"][0].update(gate_status="passed", gate_evidence_refs=[ref if x == "RUN" else x for x in stage_refs])
        write_all(r)
        return ref

    def strict_lines(self):
        rc, out = self.cli("--strict")
        return rc, [l for l in out.splitlines() if l.startswith("ERROR")], out

    def test_strict_refuses_a_close_on_a_file_a_bare_directory_a_fail_or_a_foreign_run(self):
        fail = "20260105T000000Z-fa11fa11-001"; foreign = "20260106T000000Z-f0f0f0f0-001"; bare = "20260107T000000Z-0b0b0b0b-001"
        def extra(kind):
            if kind == "fail":
                return make_imported_evidence("TST-M0-001", verdict="FAIL", name=fail)
            if kind == "foreign":
                return make_imported_evidence("TST-Z9", name=foreign)
            if kind == "bare":
                (TMP / "evidence" / bare).mkdir(parents=True, exist_ok=True); (TMP / "evidence" / bare / "run.json").write_text("{}")
                return f"evidence/{bare}"
            return "docs/ENVIRONMENT.md"
        for owner, prefix in (("work-items", "done on evidence"), ("stages", "passed on gate evidence")):
            where = "work-items/WP-00" if owner == "work-items" else "stages/M0"
            with self.subTest(owner=owner, control="its test's PASS run"):
                self.closed_on(**({"wi_refs": ["RUN"]} if owner == "work-items" else {"stage_refs": ["RUN"]}))
                rc, errors, out = self.strict_lines()
                self.assertEqual((rc, errors), (0, []), out)
            for kind, text in (("file", "{e}, a file, not a run directory"), ("fail", "{e} of verdict FAIL, not PASS"),
                               ("foreign", "{e}, a run of TST-Z9, a test the records do not hold"), ("bare", None)):
                with self.subTest(owner=owner, kind=kind):
                    self.closed_on(**({"wi_refs": ["RUN"]} if owner == "work-items" else {"stage_refs": ["RUN"]}))
                    e = extra(kind)
                    recs = json.loads((TMP / "docs" / f"{owner}.json").read_text())
                    key = "evidence_refs" if owner == "work-items" else "gate_evidence_refs"
                    recs["records"][0][key].append(e); (TMP / "docs" / f"{owner}.json").write_text(json.dumps(recs))
                    rc, errors, out = self.strict_lines()
                    self.assertEqual(rc, 50, out)
                    line = f"ERROR {where}: " + (f"{prefix} " + text.format(e=e) if text else
                                                 f"evidence {e} incomplete, missing ['command.txt', 'stdout.log', 'stderr.log', 'exit_code', 'digests.json', 'verdict.json']")
                    if kind == "fail" and owner == "stages":
                        line = f"ERROR {where}: gate evidence {e} verdict is FAIL, not PASS"  # WP-184 (i2), strict since then
                    self.assertIn(line, errors, out)
        with self.subTest("WP-186: a CI jobs record of an item naming no test stays accepted"), \
                unittest.mock.patch.object(project, "NO_TEST_DONE", LiveNoTest({"WP-00": "evidence/ci/123/jobs.json"})):  # WP-00 stands for WP-05
            self.closed_on(wi_refs=["evidence/ci/123/jobs.json"], wi_tests=())
            (TMP / "evidence" / "ci" / "123").mkdir(parents=True); (TMP / "evidence" / "ci" / "123" / "jobs.json").write_text("{}")
            rc, errors, out = self.strict_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("a CI jobs record of an item naming a test is a file"):
            self.closed_on(wi_refs=["RUN", "evidence/ci/123/jobs.json"])
            (TMP / "evidence" / "ci" / "123").mkdir(parents=True); (TMP / "evidence" / "ci" / "123" / "jobs.json").write_text("{}")
            rc, errors, out = self.strict_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn("ERROR work-items/WP-00: done on evidence evidence/ci/123/jobs.json, a file, not a run directory", errors, out)

    # WP-194 round 2 (R2): under --gate each CI run a cited run directory names (run.json ci.run_id)
    # is read through GitHub's API: completed/success, of an accepted workflow path, of head
    # source_revision, its publishing job's one manifest notice equal to the manifest of every
    # committed directory naming that run.
    def test_gate_binds_the_cited_runs_content_to_its_runs_manifest(self):
        self.addCleanup(api_reset)  # a frozen answer must not reach another case
        with self.subTest("control: the honest run, and --strict and the plain mode make no API call"):
            self.state_repo(closed=True); api_reset()
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
            self.assertIn("api repos/{owner}/{repo}/actions/runs/4242", api_calls())
            self.assertEqual(api_calls().count("api repos/{owner}/{repo}/actions/runs/4242"), 1, "one API answer per run id")
            api_reset()
            self.assert_modes(0, None, modes=("--strict", None))
            self.assertEqual(api_calls(), [])
        with self.subTest("import.json changed alone"):
            self.state_repo(closed=True); api_reset(); api_freeze("ann-4242", [{"title": "ci-evidence-manifest", "message": api_manifest()}])
            imp = TMP / "evidence" / self.A1 / "import.json"
            rec = json.loads(imp.read_text()); rec["imported_at"] = "2026-02-02T00:00:00Z"; imp.write_text(json.dumps(rec)); amend_runs()
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        def host_note():
            run = json.loads((TMP / "evidence" / self.A1 / "run.json").read_text()); run["host"] = {"note": "edited by hand"}
            (TMP / "evidence" / self.A1 / "run.json").write_text(json.dumps(run))
        for label, change in (("a changed byte in stdout.log", lambda: (TMP / "evidence" / self.A1 / "stdout.log").write_text("x")),
                              ("a changed field in run.json (G4 c: run.json is in the manifest)", host_note),
                              ("a directory added by hand under the run id", lambda: make_imported_evidence("TST-M0-001", verdict="FAIL", name="20251230T000000Z-0ad0ad0a-001"))):
            with self.subTest(label):
                self.state_repo(closed=True); api_reset()
                genuine = api_manifest()
                api_freeze("ann-4242", [{"annotation_level": "notice", "title": "ci-evidence-manifest", "message": genuine}])
                change()
                bind_runs(json.loads((TMP / "docs" / "project-state.json").read_text())["source_revision"], [n for n in run_dirs() if n.startswith("20251230")])
                rc, errors, out = self.gate_lines()
                self.assertEqual(rc, 50, out)
                n = len(project.run_dirs_named("4242", TMP / "evidence"))
                self.assertIn(f"ERROR run/4242: the committed directories of run 4242 ({n}) have manifest {api_manifest()}, the run's job 'merge' (id 4242) annotated {genuine}", errors, out)
        good = {"annotation_level": "notice", "title": "ci-evidence-manifest"}
        for label, anns, text in (("no annotation", [], "job 'merge' (id 4242) of run 4242 carries no ci-evidence-manifest annotation"),
                                  ("two annotations", [dict(good, message="a" * 64)] * 2, "job 'merge' (id 4242) of run 4242 carries 2 ci-evidence-manifest annotations"),
                                  ("a value that is not hex", [dict(good, message="Z" * 64)], f"the ci-evidence-manifest annotation of job 'merge' (id 4242) is {'Z' * 64!r}, not 64 lowercase hex")):
            with self.subTest(label):
                self.state_repo(closed=True); api_reset(); api_freeze("ann-4242", anns)
                rc, errors, out = self.gate_lines()
                self.assertEqual(rc, 50, out)
                self.assertIn(f"ERROR run/4242: {text}", errors, out)
        with self.subTest("gh not on PATH (G4 a): the gate fails closed"):
            self.state_repo(closed=True); api_reset()
            with unittest.mock.patch.object(project.shutil, "which", lambda name, *a, **k: None if name == "gh" else shutil.which(name, *a, **k)):
                rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn("ERROR run/4242: gh is not on PATH: the gate cannot read the run (fail closed)", errors, out)
        with self.subTest("the API unreadable"):
            self.state_repo(closed=True); api_reset(); (API_BIN / "run-4242.json.fail").write_text("")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn("ERROR run/4242: not readable through GitHub's API (gh api repos/{owner}/{repo}/actions/runs/4242 failed: HTTP 404: Not Found): the gate fails closed", errors, out)
        with self.subTest("a run id the API does not know (a directory of run 9999 cited)"):
            self.state_repo(closed=True); api_reset(); (API_BIN / "run-9999.json.fail").write_text("")
            d = TMP / "evidence" / self.A2
            run = json.loads((d / "run.json").read_text()); run["ci"]["run_id"] = "9999"; (d / "run.json").write_text(json.dumps(run))
            imp = json.loads((d / "import.json").read_text()); imp["ci_run_id"] = "9999"; (d / "import.json").write_text(json.dumps(imp))
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn("ERROR run/9999: not readable through GitHub's API (gh api repos/{owner}/{repo}/actions/runs/9999 failed: HTTP 404: Not Found): the gate fails closed", errors, out)
        for label, over, text in (("a failed run", {"conclusion": "failure"}, "run 4242 is completed/failure, not completed/success"),
                                  ("another workflow file", {"path": ".github/workflows/gate.yml"}, "run 4242 ran '.github/workflows/gate.yml', not a workflow file the import accepts"),
                                  ("another head", {"head_sha": "c" * 40}, "run 4242 is of head " + "c" * 40 + ", not of source_revision {src}"),
                                  ("no head (G4 b)", {"head_sha": None}, "run 4242 is of head None, not of source_revision {src}")):
            with self.subTest(label):
                src = self.state_repo(closed=True); api_reset()
                st = json.loads((TMP / "docs" / "project-state.json").read_text())["source_revision"]
                api_freeze("run-4242", {"status": "completed", "conclusion": "success", "name": "verify", "path": ".github/workflows/verify.yml", "head_sha": st, "event": "push",
                                        "run_attempt": 1, "repository": {"full_name": REPO_NAME}, "head_repository": {"full_name": REPO_NAME}, "pull_requests": [], **over})
                rc, errors, out = self.gate_lines()
                self.assertEqual(rc, 50, out)
                self.assertIn("ERROR run/4242: " + text.format(src=st), errors, out)

    # WP-194 round 3 (the final red team's 1): a hand-made PASS directory of an honest run, added by
    # a records commit, cannot leave its run's manifest by blanking a field of its CI identity.
    HAND = "20260103T000000Z-0a0d0a0d-001"

    def hand_made_run(self, cite=True, **ci):
        """The red team's reproduction: the honest run 4242, its genuine annotation frozen; a records
        commit adds a hand-made PASS directory of run 4242 (head_sha = source_revision, import.json
        present, ci fields set by `ci`, None to drop one), cited by WP-00 and TST-M0-001 when `cite`.
        Returns (ref, the genuine digest)."""
        first = self.state_repo(closed=True); api_reset()
        genuine = api_manifest()
        api_freeze("ann-4242", [{"annotation_level": "notice", "title": "ci-evidence-manifest", "message": genuine}])
        ref = make_imported_evidence("TST-M0-001", name=self.HAND); d = TMP / ref
        run = json.loads((d / "run.json").read_text()); run["ci"]["head_sha"] = first
        for k, v in ci.items():
            run["ci"].pop(k) if v is None else run["ci"].__setitem__(k, v)
        (d / "run.json").write_text(json.dumps(run)); (d / "stdout.log").write_text("hand-made, never ran")
        imp = json.loads((d / "import.json").read_text()); imp["head_sha"] = first; (d / "import.json").write_text(json.dumps(imp))
        if cite:
            for name in ("tests", "work-items"):
                p = TMP / "docs" / f"{name}.json"; data = json.loads(p.read_text())
                data["records"][0]["evidence_refs"] = [ref]; p.write_text(json.dumps(data))
        git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records: a hand-made run directory")
        return ref, genuine

    def test_gate_refuses_a_cited_run_directory_without_a_readable_ci_identity(self):
        self.addCleanup(api_reset)
        with self.subTest("the reproduction with sha set: refused by the run's manifest"):
            ref, genuine = self.hand_made_run()
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR run/4242: the committed directories of run 4242 (3) have manifest {api_manifest()}, the run's job 'merge' (id 4242) annotated {genuine}", errors, out)
        for field in project.CI_IDENTITY_FIELDS:
            for value in ("", None):
                with self.subTest(field=field, value=value):
                    ref, genuine = self.hand_made_run(**{field: value})
                    rc, errors, out = self.gate_lines()
                    self.assertEqual(rc, 50, out)
                    for where in ("tests/TST-M0-001", "work-items/WP-00"):
                        self.assertIn(f"ERROR {where}: evidence {ref}: run.json ci.{field} is missing or empty (the gate cannot name the run it is of)", errors, out)
        with self.subTest("no ci object at all"):
            ref, genuine = self.hand_made_run(); d = TMP / ref
            run = json.loads((d / "run.json").read_text()); run.pop("ci"); (d / "run.json").write_text(json.dumps(run))
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records: no ci")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR tests/TST-M0-001: evidence {ref}: run.json carries no readable ci object (the gate cannot name the run it is of)", errors, out)
        with self.subTest("an uncited directory with sha empty stays in its run's manifest (collected by ci.run_id alone)"):
            ref, genuine = self.hand_made_run(cite=False, sha="")
            self.assertEqual(len(project.run_dirs_named("4242", TMP / "evidence")), 3)
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR run/4242: the committed directories of run 4242 (3) have manifest {api_manifest()}, the run's job 'merge' (id 4242) annotated {genuine}", errors, out)

    # WP-194 round 3 (G9): a symbolic link in a run directory is refused when the manifest is
    # computed, at the annotation and under --gate; only the top-level import.json is left out.
    def test_the_manifest_refuses_a_symbolic_link_and_leaves_out_the_top_level_import_json_alone(self):
        self.addCleanup(api_reset)
        for label, make in (("a link to a file", lambda d: (d / "linked.log").symlink_to("stdout.log")),
                            ("a link to a directory", lambda d: (d / "linked").symlink_to(d.parent / self.A2, target_is_directory=True))):
            with self.subTest(label):
                self.state_repo(closed=True); api_reset()
                genuine = api_manifest()
                api_freeze("ann-4242", [{"annotation_level": "notice", "title": "ci-evidence-manifest", "message": genuine}])
                d = TMP / "evidence" / self.A1; make(d)
                name = next(p.name for p in d.iterdir() if p.is_symlink())
                text = f"{self.A1}/{name} is a symbolic link (a run directory holds files and directories alone)"
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = project.main(["evidence-manifest", "--run", "4242", "--annotate"])
                self.assertEqual((rc, out.getvalue().strip()), (project.E_VALIDATION, f"evidence-manifest refused: {text}"))
                rc, errors, out = self.gate_lines()
                self.assertEqual(rc, 50, out)
                self.assertIn(f"ERROR run/4242: the manifest of the committed directories of run 4242 cannot be computed: {text}: the gate fails closed", errors, out)
        with self.subTest("a nested import.json is in the manifest, the top-level one is not"):
            d = TMP / "evidence" / self.A1
            self.state_repo(closed=True)
            before = api_manifest()
            (d / "import.json").write_text("{}")
            self.assertEqual(api_manifest(), before)
            (d / "sub").mkdir(); (d / "sub" / "import.json").write_text("{}")
            self.assertNotEqual(api_manifest(), before)
            self.assertIn(f"{self.A1}/sub/import.json {sha(b'{}')}", project.evidence_manifest([d])[0])

    def test_the_real_import_and_checkpoint_pass_the_gate_and_one_code_line_breaks_it(self):
        """WP-194 round 2 (the audit's item 9): the procedure on the real code path, in a scratch
        repository at TMP: commit C (records claiming WP-00 done and M0 passed, verify.yml), the CI
        run of C on a ci-evidence/4242 branch of a local origin, cmd_import_ci_evidence, then
        cmd_checkpoint, then a records-only commit: --gate passes; one more commit touching a code
        line fails it. Stubbed: GitHub's API (the fake gh, its run and annotation frozen as the run
        of C states them), the origin (a local bare repository) and the CI runner that wrote the run
        directories (make_imported_evidence, its receipt dropped)."""
        c = self.import_and_checkpoint_c()
        rc, errors, out = self.gate_lines()
        self.assertEqual((rc, errors), (0, []), out)
        (TMP / "tools").mkdir(exist_ok=True); (TMP / "tools" / "x.py").write_text("y = 1\n"); self.addCleanup(shutil.rmtree, TMP / "tools", True)
        git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "one code line")
        rc, errors, out = self.gate_lines()
        self.assertEqual(rc, 50, out)
        self.assertIn(f"ERROR project-state: source_revision {c[:8]} is behind HEAD {git_in_tmp('rev-parse', 'HEAD')[:8]} by a change outside new run directories, "
                      "the automation log and the record files: tools/x.py", errors, out)

    A3 = "20260103T000000Z-a3a3a3a3-001"

    # WP-194 correction 6: a second run of C whose directories interleave with 4242's (the first
    # real cycle, 8e3039d817): B1 of TST-M0-001 older than A1, B2 of TST-M0-002 newer than A2.
    B1, B2 = "20260101T235959Z-b1b1b1b1-001", "20260102T000001Z-b2b2b2b2-001"

    def import_and_checkpoint_c(self, wi_done=True, exit_conditions=None, second_run=False, interleaved=None, stage_open=False):
        """The lock case's procedure up to the records commit R (WP-00 done at C, or active when not
        `wi_done`); returns C. interleaved: "4242" or "4343", the run of C imported first of the two
        whose directories interleave (B1, B2 in run 4343)."""
        self.addCleanup(api_reset); self.addCleanup(shutil.rmtree, TMP / ".git", True)
        self.addCleanup(lambda: [p.unlink() for p in (TMP / "docs" / "project-state.json",) if p.exists()])
        if (TMP / ".git").exists(): shutil.rmtree(TMP / ".git")
        r = self.two_passing_tests()
        if wi_done:
            r["work-items"][0].update(status="done", status_history=["planned", "active", "done"], evidence_refs=[f"evidence/{self.A1}"])
        else:
            r["work-items"][0].update(status="active", status_history=["planned", "active"])
        r["stages"][0].update(gate_status="passed", gate_evidence_refs=[f"evidence/{self.A2}"])
        if interleaved == "4343":  # the stage names the run of TST-M0-002 imported first, as A2 when 4242 is
            r["stages"][0]["gate_evidence_refs"] = [f"evidence/{self.B2}"]
        if stage_open:  # WP-197: M0 open at C (the control of a requirement moved out of an open stage)
            r["stages"][0]["gate_status"] = "open"
        if exit_conditions is not None:
            r["stages"][0]["exit_conditions"] = exit_conditions
        for t in r["tests"]:
            t.update(verdict="NOT_RUN", evidence_refs=[])
        write_all(r); policy("5. **الترتيب:** WP-00."); state_file()
        (TMP / ".github" / "workflows").mkdir(parents=True, exist_ok=True); (TMP / ".github" / "workflows" / "verify.yml").write_text("name: verify\n")
        self.addCleanup(shutil.rmtree, TMP / ".github", True)
        base = Path(tempfile.mkdtemp(prefix="nawah-validate-lock-")); self.addCleanup(shutil.rmtree, base, True)
        work = base / "work"; (work / "evidence").mkdir(parents=True)
        for n in (self.A1, self.A2):
            shutil.move(str(TMP / "evidence" / n), str(work / "evidence" / n)); (work / "evidence" / n / "import.json").unlink()
        git_in_tmp("init", "-q"); c = commit_but_runs("C: the code commit the CI run ran on")
        for n in (self.A1, self.A2):
            run = json.loads((work / "evidence" / n / "run.json").read_text()); run["ci"]["head_sha"] = c; (work / "evidence" / n / "run.json").write_text(json.dumps(run))
            # the runner names the governing files its verdict rests on (WP-195): verify.yml is in this tree
            v = json.loads((work / "evidence" / n / "verdict.json").read_text())
            for g_ in project.GOVERNING_INPUTS:
                if (TMP / g_).is_file():
                    v["inputs"][g_] = sha((TMP / g_).read_bytes())
            v["inputs_digest"] = sha("\n".join(f"{k}={x}" for k, x in sorted(v["inputs"].items())).encode())
            (work / "evidence" / n / "verdict.json").write_text(json.dumps(v)); (work / "evidence" / n / "digests.json").write_text(json.dumps(v["inputs"]))
        manifest = project.evidence_manifest([work / "evidence" / self.A1, work / "evidence" / self.A2])[1]
        g = lambda cwd, *a: subprocess.run(["git", "-c", "user.email=x@x", "-c", "user.name=x", *a], cwd=cwd, check=True, capture_output=True, text=True)
        g(base, "init", "-q", "--bare", "origin"); g(work, "init", "-q"); g(work, "checkout", "-q", "-b", "ci-evidence/4242")
        g(work, "add", "-A"); g(work, "commit", "-q", "-m", "CI evidence"); g(work, "push", "-q", str(base / "origin"), "ci-evidence/4242")
        git_in_tmp("remote", "add", "origin", str(base / "origin"))
        api_freeze("run-4242", {"status": "completed", "conclusion": "success", "name": "verify", "path": ".github/workflows/verify.yml", "head_sha": c, "event": "push",
                                "run_attempt": 1, "repository": {"full_name": REPO_NAME}, "head_repository": {"full_name": REPO_NAME}, "pull_requests": []})
        api_freeze("ann-4242", [{"annotation_level": "notice", "title": "ci-evidence-manifest", "message": manifest}])
        out = io.StringIO()
        if interleaved:
            w2 = base / "work2"; (w2 / "evidence").mkdir(parents=True)
            for a, b in ((self.A1, self.B1), (self.A2, self.B2)):
                shutil.copytree(work / "evidence" / a, w2 / "evidence" / b)
                for f, fn in (("run.json", lambda d: d["ci"].update(run_id="4343")), ("verdict.json", lambda d, b=b: d.update(run_id=b))):
                    d = json.loads((w2 / "evidence" / b / f).read_text()); fn(d); (w2 / "evidence" / b / f).write_text(json.dumps(d))
            g(w2, "init", "-q"); g(w2, "checkout", "-q", "-b", "ci-evidence/4343"); g(w2, "add", "-A"); g(w2, "commit", "-q", "-m", "CI evidence")
            g(w2, "push", "-q", str(base / "origin"), "ci-evidence/4343")
            api_freeze("run-4343", {"status": "completed", "conclusion": "success", "name": "verify", "path": ".github/workflows/verify.yml", "head_sha": c, "event": "push",
                                    "run_attempt": 1, "repository": {"full_name": REPO_NAME}, "head_repository": {"full_name": REPO_NAME}, "pull_requests": []})
            api_freeze("ann-4343", [{"annotation_level": "notice", "title": "ci-evidence-manifest",
                                     "message": project.evidence_manifest([w2 / "evidence" / self.B1, w2 / "evidence" / self.B2])[1]}])
        for rid in (("4242", "4343") if interleaved == "4242" else ("4343", "4242") if interleaved else ("4242",)):
            with contextlib.redirect_stdout(out), fake_api():
                self.assertEqual(project.cmd_import_ci_evidence(rid), 0, out.getvalue())
        if second_run:  # a second run of C, 4343, with a newer directory of TST-M0-001 alone
            w2 = base / "work2"; (w2 / "evidence").mkdir(parents=True)
            shutil.copytree(work / "evidence" / self.A1, w2 / "evidence" / self.A3)
            for f, fn in (("run.json", lambda d: d["ci"].update(run_id="4343")), ("verdict.json", lambda d: d.update(run_id=self.A3))):
                d = json.loads((w2 / "evidence" / self.A3 / f).read_text()); fn(d); (w2 / "evidence" / self.A3 / f).write_text(json.dumps(d))
            g(w2, "init", "-q"); g(w2, "checkout", "-q", "-b", "ci-evidence/4343"); g(w2, "add", "-A"); g(w2, "commit", "-q", "-m", "CI evidence")
            g(w2, "push", "-q", str(base / "origin"), "ci-evidence/4343")
            api_freeze("run-4343", {"status": "completed", "conclusion": "success", "name": "verify", "path": ".github/workflows/verify.yml", "head_sha": c, "event": "push",
                                    "run_attempt": 1, "repository": {"full_name": REPO_NAME}, "head_repository": {"full_name": REPO_NAME}, "pull_requests": []})
            api_freeze("ann-4343", [{"annotation_level": "notice", "title": "ci-evidence-manifest", "message": project.evidence_manifest([w2 / "evidence" / self.A3])[1]}])
            with contextlib.redirect_stdout(out), fake_api():
                self.assertEqual(project.cmd_import_ci_evidence("4343"), 0, out.getvalue())
        with contextlib.redirect_stdout(out), fake_api():
            self.assertEqual(project.cmd_checkpoint("lock case"), 0, out.getvalue())
        self.assertEqual(json.loads((TMP / "docs" / "project-state.json").read_text())["source_revision"], c)
        git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records: import and checkpoint of C")
        changed = git_in_tmp("diff", "--name-only", "HEAD~1", "HEAD").split()
        self.assertIn("docs/tests.json", changed); self.assertIn(project.AUTOMATION_LOG, changed)
        return c

    # WP-194 round 3 (G10, the owner's control 2, "without a circular lock"): a checkpoint on a
    # records-only descendant of the state's source_revision keeps it, so a close after R needs no
    # new pair of runs; any other difference writes HEAD, as before.
    def checkpoint(self, note):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(project.cmd_checkpoint(note), 0, out.getvalue())
        self.last_checkpoint = out.getvalue()
        return json.loads((TMP / "docs" / "project-state.json").read_text())["source_revision"]

    def close_wp00(self):
        p = TMP / "docs" / "work-items.json"; d = json.loads(p.read_text())
        d["records"][0].update(status="done", status_history=["planned", "active", "done"], evidence_refs=[f"evidence/{self.A1}"]); p.write_text(json.dumps(d))

    def runs_of(self, rev, tests, run_id="4343"):
        """Imported runs of commit `rev` (CI run `run_id`) for `tests` ({test id: directory name}),
        naming the governing files of TMP, and the records re-pointed to them (round 4, R4-5)."""
        refs = {}
        for tid, name in tests.items():
            ref = make_imported_evidence(tid, name=name); d = TMP / ref
            run = json.loads((d / "run.json").read_text()); run["ci"].update(run_id=run_id, head_sha=rev); (d / "run.json").write_text(json.dumps(run))
            imp = json.loads((d / "import.json").read_text()); imp.update(ci_run_id=run_id, head_sha=rev); (d / "import.json").write_text(json.dumps(imp))
            v = json.loads((d / "verdict.json").read_text())
            for g_ in project.GOVERNING_INPUTS:
                if (TMP / g_).is_file():
                    v["inputs"][g_] = sha((TMP / g_).read_bytes())
            v["inputs_digest"] = sha("\n".join(f"{k}={x}" for k, x in sorted(v["inputs"].items())).encode())
            (d / "verdict.json").write_text(json.dumps(v)); (d / "digests.json").write_text(json.dumps(v["inputs"]))
            refs[tid] = ref
        for name in ("tests", "stages"):
            p = TMP / "docs" / f"{name}.json"; data = json.loads(p.read_text())
            for rec in data["records"]:
                if name == "tests" and rec["id"] in refs:
                    rec["evidence_refs"] = [refs[rec["id"]]]
                if name == "stages" and "TST-M0-002" in refs:
                    rec["gate_evidence_refs"] = [refs["TST-M0-002"]]
            p.write_text(json.dumps(data))
        return refs

    def test_the_runs_of_a_records_only_head_are_bound_by_a_checkpoint_that_writes_it(self):
        # round 4 (R4-5, the audit's 1): a run directory new since source_revision naming another
        # head makes the checkpoint write HEAD; mixed heads are never accepted.
        R1, R2 = "20260104T000000Z-c1c1c1c1-001", "20260104T000000Z-c2c2c2c2-001"
        with self.subTest("(i) runs of R for every cited test: HEAD is written and the gate passes"):
            c = self.import_and_checkpoint_c(wi_done=False); r = git_in_tmp("rev-parse", "HEAD")
            self.runs_of(r, {"TST-M0-001": R1, "TST-M0-002": R2})
            self.assertEqual(self.checkpoint("the runs of R"), r)
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records: the runs of R")
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("(ii) a run of R for one test, the other of C: HEAD is written and the run of C is refused"):
            c = self.import_and_checkpoint_c(wi_done=False); r = git_in_tmp("rev-parse", "HEAD")
            self.runs_of(r, {"TST-M0-001": R1})
            self.assertEqual(self.checkpoint("one run of R"), r)
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records: one run of R")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR tests/TST-M0-002: evidence evidence/{self.A2} is a run of {c[:8]}, not of source_revision {r[:8]} "
                          "(a verdict a passed stage or a done item rests on is of the checkpointed commit)", errors, out)

    # round 4 (R4-2, the red team's 2): under --gate a commit after source_revision only adds under
    # evidence/ (the automation log, which the import and the checkpoint append to, excepted).
    def test_gate_refuses_a_commit_after_source_revision_deleting_or_modifying_evidence(self):
        B = "20260106T000000Z-0f0f0f0f-001"
        with self.subTest("the red team's reproduction: a FAIL run of S committed, then deleted and its test re-pointed"):
            first = self.state_repo(closed=True); api_reset()
            make_imported_evidence("TST-M0-001", verdict="FAIL", name=B); bind_runs(first, [B])
            d = TMP / "evidence" / B
            run = json.loads((d / "run.json").read_text()); run["ci"]["run_id"] = "5555"; (d / "run.json").write_text(json.dumps(run))
            imp = json.loads((d / "import.json").read_text()); imp["ci_run_id"] = "5555"; (d / "import.json").write_text(json.dumps(imp))
            p = TMP / "docs" / "tests.json"; data = json.loads(p.read_text()); old = list(data["records"][0]["evidence_refs"])
            data["records"][0].update(evidence_refs=[f"evidence/{B}"], verdict="FAIL"); p.write_text(json.dumps(data))
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "import of a FAIL re-run of S")
            shutil.rmtree(d); data["records"][0].update(evidence_refs=old, verdict="PASS"); p.write_text(json.dumps(data))
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records: the FAIL run removed")
            head = git_in_tmp("rev-parse", "HEAD")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR project-state: commit {head[:8]} deletes evidence/{B}/command.txt: after source_revision a commit only adds under evidence/ "
                          f"(but {project.AUTOMATION_LOG})", errors, out)
        with self.subTest("a file modified inside a directory added after source_revision"):
            first = self.state_repo(closed=True)
            make_imported_evidence("TST-M0-001", verdict="FAIL", name=B); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "a run")
            (TMP / "evidence" / B / "stdout.log").write_text("edited"); git_in_tmp("commit", "-q", "-am", "edit it")
            head = git_in_tmp("rev-parse", "HEAD")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR project-state: commit {head[:8]} modifies evidence/{B}/stdout.log: after source_revision a commit only adds under evidence/ "
                          f"(but {project.AUTOMATION_LOG})", errors, out)
        log = project.AUTOMATION_LOG
        for label, how in (("the automation log deleted", "delete"), ("an earlier line of it rewritten", "rewrite"), ("it truncated in the working tree", "tree")):
            with self.subTest(label):
                first = self.state_repo(closed=True)
                (TMP / log).parent.mkdir(parents=True, exist_ok=True); (TMP / log).write_text('{"a": 1}\n'); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "log")
                (TMP / log).write_text('{"a": 1}\n{"b": 2}\n'); git_in_tmp("commit", "-q", "-am", "an append")  # control: appended, accepted
                if how == "delete":
                    git_in_tmp("rm", "-q", log); git_in_tmp("commit", "-q", "-m", "drop the log")
                elif how == "rewrite":
                    (TMP / log).write_text('{"a": 9}\n{"b": 2}\n{"c": 3}\n'); git_in_tmp("commit", "-q", "-am", "rewrite")
                else:
                    (TMP / log).write_text('{"a": 1}\n')
                head = git_in_tmp("rev-parse", "HEAD")
                rc, errors, out = self.gate_lines()
                self.assertEqual(rc, 50, out)
                who = "an uncommitted change" if how == "tree" else f"commit {head[:8]}"
                self.assertEqual([l for l in errors if log in l], [f"ERROR project-state: {who} {'deletes' if how == 'delete' else 'rewrites'} {log}: after source_revision it is only appended to"], out)
        with self.subTest("the same in the working tree"):
            first = self.state_repo(closed=True)
            make_imported_evidence("TST-M0-001", verdict="FAIL", name=B); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "a run")
            (TMP / "evidence" / B / "stdout.log").write_text("edited")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR project-state: an uncommitted change modifies evidence/{B}/stdout.log: after source_revision a commit only adds under evidence/ "
                          f"(but {project.AUTOMATION_LOG})", errors, out)

    # WP-198 (the red team's SHOULD FIX-1): the append-only rule of the automation log fails closed
    # when git cannot read a parent's copy (or HEAD's, for the working tree) that the commit's tree
    # holds: the parent's blob object is removed from the scratch repository's object store, so the
    # real reader (git show) fails while git ls-tree still lists the entry. A copy a parent's tree
    # does not hold is no error: a merge appending to the log, one parent not holding it, passes (a
    # first commit of the log is status A and never reaches git_blob_held).
    def test_append_only_fails_closed_when_a_parent_blob_cannot_be_read(self):
        log = project.AUTOMATION_LOG

        def drop_blob(rev):
            sha = git_in_tmp("rev-parse", f"{rev}:{log}")
            obj = TMP / ".git" / "objects" / sha[:2] / sha[2:]
            self.assertTrue(obj.is_file(), f"the fixture expects a loose object for {rev}:{log}")
            obj.unlink()

        def two_commits(second):
            self.state_repo(closed=True)
            (TMP / log).parent.mkdir(parents=True, exist_ok=True)
            (TMP / log).write_text('{"wp198": 1}\n'); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "log")
            (TMP / log).write_text(second); git_in_tmp("commit", "-q", "-am", "second")
            return git_in_tmp("rev-parse", "HEAD"), git_in_tmp("rev-parse", "HEAD~1")

        with self.subTest("control: a commit that only appends passes"):
            two_commits('{"wp198": 1}\n{"wp198": 2}\n')
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("control: a merge appending to the log, one parent not holding it, passes"):
            self.state_repo(closed=True)
            main = git_in_tmp("rev-parse", "--abbrev-ref", "HEAD"); git_in_tmp("branch", "wp198-side")
            (TMP / log).parent.mkdir(parents=True, exist_ok=True)
            (TMP / log).write_text('{"wp198": 1}\n'); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "log")
            git_in_tmp("checkout", "-q", "wp198-side"); git_in_tmp("commit", "-q", "--allow-empty", "-m", "side, no log")
            git_in_tmp("checkout", "-q", main); git_in_tmp("merge", "-q", "--no-ff", "--no-commit", "wp198-side")
            (TMP / log).write_text('{"wp198": 1}\n{"wp198": 2}\n'); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "merge, appending")
            side = git_in_tmp("rev-parse", "HEAD^2")
            self.assertEqual(git_in_tmp("ls-tree", side, "--", log), "", "the fixture's second parent does not hold the log")
            self.assertIn(log, git_in_tmp("diff-tree", "-r", "-m", "--name-only", "--no-commit-id", "HEAD", "--", log), "the merge changes the log against a parent")
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("control: the parent's copy readable, the rewrite is refused by the append-only line"):
            head, _ = two_commits('{"wp198": 9}\n')
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertEqual([l for l in errors if log in l], [f"ERROR project-state: commit {head[:8]} rewrites {log}: after source_revision it is only appended to"], out)
        with self.subTest("the parent's copy unreadable: the gate fails closed"):
            head, parent = two_commits('{"wp198": 9}\n'); drop_blob("HEAD~1")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR project-state: git cannot read {log} at {parent[:8]}, a parent of commit {head[:8]}: the gate fails closed", errors, out)
        with self.subTest("HEAD's copy unreadable while the working tree rewrites it: the gate fails closed"):
            # HEAD adds the log (no commit-level read of it); the working tree rewrites it
            self.state_repo(closed=True)
            (TMP / log).parent.mkdir(parents=True, exist_ok=True)
            (TMP / log).write_text('{"wp198": 1}\n'); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "log")
            drop_blob("HEAD"); (TMP / log).write_text('{"wp198": 9}\n')
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR project-state: git cannot read {log} at HEAD: the gate fails closed", errors, out)

    def test_append_only_holds_against_every_parent_of_a_merge(self):
        # WP-198 (the red team's finding of 2026-12-05): a merge's copy of the automation log
        # starts with the copy of each of its parents, not of some of them; a merge dropping a line
        # its first or second parent, or any of the three parents of an octopus merge, appended is
        # refused (the SECURITY mutants M875 to M879); so is one whose first parent appended a line
        # and added a run directory, read against its first parent before its second (M919).
        log = project.AUTOMATION_LOG
        refused = "ERROR project-state: commit {} rewrites " + log + ": after source_revision it is only appended to"

        def merge_of(*appended, first=None, run=False):
            """A merge whose copy of the log is '{"wp198": 1}' then '{"wp198": 9}'; its first parent
            appended `first` to '{"wp198": 1}' or kept it (None), and added two files under a run
            directory if `run`; parent k + 2 appended appended[k] to '{"wp198": 1}' or kept it (None)."""
            self.state_repo(closed=True)
            main = git_in_tmp("rev-parse", "--abbrev-ref", "HEAD")
            (TMP / log).parent.mkdir(parents=True, exist_ok=True)
            (TMP / log).write_text('{"wp198": 1}\n'); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "log")
            base = git_in_tmp("rev-parse", "HEAD")
            if first is not None:
                (TMP / log).write_text('{"wp198": 1}\n' + first)
                if run:
                    d = TMP / "evidence" / "20260107T000000Z-0e0e0e0e-001"
                    d.mkdir(parents=True, exist_ok=True); (d / "x.txt").write_text("x"); (d / "y.txt").write_text("y")
                git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "parent 1, appending")
            parents = [git_in_tmp("rev-parse", "HEAD")]
            for k, line in enumerate(appended, 2):
                git_in_tmp("checkout", "-q", "--detach", base)
                if line is None:
                    git_in_tmp("commit", "-q", "--allow-empty", "-m", f"parent {k}, the log kept")
                else:
                    (TMP / log).write_text('{"wp198": 1}\n' + line); git_in_tmp("commit", "-q", "-am", f"parent {k}, appending")
                parents.append(git_in_tmp("rev-parse", "HEAD"))
            git_in_tmp("checkout", "-q", main)
            (TMP / log).write_text('{"wp198": 1}\n{"wp198": 9}\n'); git_in_tmp("add", "-A")
            merge = git_in_tmp("commit-tree", git_in_tmp("write-tree"), *[a for q in parents for a in ("-p", q)], "-m", "merge")
            git_in_tmp("reset", "-q", "--hard", merge)
            self.assertEqual(git_in_tmp("rev-list", "--parents", "-n", "1", "HEAD").split(), [merge, *parents], "the fixture's merge and its parents")
            return merge

        with self.subTest("control: an octopus merge whose parents keep the log passes"):
            merge_of(None, None)
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("control: a merge holding the line its second parent appended passes"):
            merge_of('{"wp198": 9}\n', None)
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("a merge dropping the line its first parent appended is refused"):
            merge = merge_of(None, first='{"wp198": 5}\n')
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertEqual([l for l in errors if log in l], [refused.format(merge[:8])], out)
        with self.subTest("a merge dropping the line its second parent appended is refused"):
            merge = merge_of('{"wp198": 2}\n')
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertEqual([l for l in errors if log in l], [refused.format(merge[:8])], out)
        with self.subTest("an octopus merge dropping the line its first parent appended is refused"):
            merge = merge_of(None, None, first='{"wp198": 5}\n')
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertEqual([l for l in errors if log in l], [refused.format(merge[:8])], out)
        with self.subTest("an octopus merge dropping the line its second parent appended is refused"):
            merge = merge_of('{"wp198": 2}\n', None)
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertEqual([l for l in errors if log in l], [refused.format(merge[:8])], out)
        with self.subTest("an octopus merge dropping the line its third parent appended is refused"):
            merge = merge_of(None, '{"wp198": 3}\n')
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertEqual([l for l in errors if log in l], [refused.format(merge[:8])], out)
        with self.subTest("a merge keeping its second parent's line over the line and run directory its first added is refused"):
            merge = merge_of('{"wp198": 9}\n', first='{"wp198": 5}\n', run=True)
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertEqual([l for l in errors if log in l], [refused.format(merge[:8])], out)

    def test_append_only_reports_each_rewrite_in_the_commit_range(self):
        self.state_repo(closed=True)
        log = project.AUTOMATION_LOG
        path = TMP / log
        path.parent.mkdir(parents=True, exist_ok=True)

        def revision(message, contents, *parents):
            path.write_bytes(contents)
            git_in_tmp("add", "--", log)
            tree = git_in_tmp("write-tree")
            parent_args = [arg for parent in parents for arg in ("-p", parent)]
            return git_in_tmp("commit-tree", tree, *parent_args, "-m", message)

        def check_history(tip, expected_rewrites):
            git_in_tmp("reset", "--hard", "-q", tip)
            problems = project.Problems(gate=True)
            project.check_state_revision(source, tip, problems)
            self.assertCountEqual(problems.errors, [
                f"project-state: commit {rev[:8]} rewrites {log}: after source_revision it is only appended to"
                for rev in expected_rewrites
            ])

        initial = b'{"event":0}\n'
        common = b'{"event":1}\n'
        longer = common + b'{"event":2}\n'
        source = revision("source", initial, git_in_tmp("rev-parse", "HEAD"))
        with self.subTest("compatible parent logs of different lengths"):
            left = revision("append", initial + longer, source)
            right = revision("keep", initial, source)
            check_history(revision("merge compatible logs", initial + longer, left, right), [])

        with self.subTest("oldest commit, side branch and merge each have their own diagnostic"):
            oldest = revision("first after source", common, source)
            left = revision("append on main", longer, oldest)
            right = revision("replace on side", b'{"event":3}\n', oldest)
            merge = revision("keep main log", longer, left, right)
            tip = revision("keep merge log", longer, merge)
            check_history(tip, [oldest, right, merge])

    def test_append_only_reads_each_change_of_the_log_as_bytes(self):
        # WP-198 (the red team's pass of 2026-12-05 on the follow-up): the log's rule is read on any
        # change of it git lists (a commit adding a run directory with it, a change of type) and
        # compares bytes as a prefix (not containment, not lines); the SECURITY mutants M913-M917 and
        # M920 (the run directory holds two files, so the log is a commit's third changed path).
        log = project.AUTOMATION_LOG
        refused = "ERROR project-state: commit {} rewrites " + log + ": after source_revision it is only appended to"
        run = Path("evidence") / "20260107T000000Z-0e0e0e0e-001"

        def changed(write, with_run=False):
            """The log '{"wp198": 1}' committed, then one commit that changes it by write() (and adds two
            files under a new run directory, whose name sorts before evidence/automation, if with_run)."""
            self.state_repo(closed=True)
            (TMP / log).parent.mkdir(parents=True, exist_ok=True)
            (TMP / log).write_text('{"wp198": 1}\n'); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "log")
            write()
            if with_run:
                (TMP / run).mkdir(parents=True, exist_ok=True); (TMP / run / "x.txt").write_text("x"); (TMP / run / "y.txt").write_text("y")
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "the change")
            return git_in_tmp("rev-parse", "HEAD")

        def symlink():
            (TMP / log).unlink(); os.symlink("x", TMP / log)

        cases = (
            ("control: a commit adding a run directory and appending to the log is not refused by the line",
             lambda: (TMP / log).write_text('{"wp198": 1}\n{"wp198": 2}\n'), True, False),
            ("a commit adding a run directory and rewriting the log is refused",
             lambda: (TMP / log).write_text('{"wp198": 9}\n'), True, True),
            ("a line put before the log's first is refused",
             lambda: (TMP / log).write_text('{"wp198": 0}\n{"wp198": 1}\n'), False, True),
            ("the log made a symbolic link to other text is refused", symlink, False, True),
            ("the last line's terminator rewritten is refused",
             lambda: (TMP / log).write_bytes(b'{"wp198": 1}\r\n'), False, True),
        )
        for name, write, with_run, is_refused in cases:
            with self.subTest(name):
                head = changed(write, with_run)
                rc, errors, out = self.gate_lines()
                if (TMP / log).is_symlink():
                    (TMP / log).unlink()
                self.assertEqual([l for l in errors if log in l], [refused.format(head[:8])] if is_refused else [], out)
                if is_refused:
                    self.assertEqual(rc, 50, out)

    # round 5 (R5-1, R5-2): against the record files as source_revision holds them, the claims may
    # not shrink and the newest run of source_revision of each test binds it. The red team's fixture: the honest
    # run 4242 of C gives TST-M0-001 FAIL and TST-M0-002 PASS.
    def honest_fail(self):
        orig = make_imported_evidence
        def fail_first(test_id, verdict="PASS", **kw):
            return orig(test_id, verdict="FAIL" if test_id == "TST-M0-001" else verdict, **kw)
        with unittest.mock.patch.object(sys.modules[__name__], "make_imported_evidence", fail_first):
            return self.import_and_checkpoint_c(wi_done=False)

    def edit(self, name, fn):
        p = TMP / "docs" / f"{name}.json"; d = json.loads(p.read_text()); fn({r["id"]: r for r in d["records"]}, d["records"]); p.write_text(json.dumps(d))

    def close_on(self, tests, refs):
        self.edit("work-items", lambda by, _: by["WP-00"].update(status="done", status_history=["planned", "active", "done"], test_ids=tests, evidence_refs=refs))

    def test_gate_refuses_a_claim_narrowed_after_the_evidence(self):
        A1, A2 = f"evidence/{self.A1}", f"evidence/{self.A2}"
        with self.subTest("the red team's A: the FAIL test set N/A, WP-00 done on both tests, the requirement verified"):
            c = self.honest_fail()
            self.edit("tests", lambda by, _: by["TST-M0-001"].update(verdict="N/A", evidence_refs=[], verdict_reason="n/a"))
            self.edit("requirements", lambda by, _: by["REQ-M0-001"].update(implementation_status="verified_in_scope", evidence_refs=[A2]))
            self.close_on(["TST-M0-001", "TST-M0-002"], [A2]); self.checkpoint("A"); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "A")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR tests/TST-M0-001: {A1} is the newest run of source_revision {c[:8]} of this test (verdict FAIL); the record says N/A on []", errors, out)
            self.assertIn(f"ERROR tests/TST-M0-001: verdict N/A, not N/A at source_revision {c[:8]} (a claim may not shrink)", errors, out)
        with self.subTest("the red team's B: the FAIL test's record deleted"):
            c = self.honest_fail()
            self.edit("tests", lambda by, recs: recs.remove(by["TST-M0-001"]))
            self.edit("requirements", lambda by, _: by["REQ-M0-001"].update(test_ids=["TST-M0-002"], implementation_status="verified_in_scope", evidence_refs=[A2]))
            self.close_on(["TST-M0-002"], [A2]); self.checkpoint("B"); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "B")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR {A1}: a run of source_revision {c[:8]} of TST-M0-001, a test the records do not hold", errors, out)
            self.assertIn(f"ERROR tests/TST-M0-001: held at source_revision {c[:8]}, absent at HEAD (a claim may not shrink)", errors, out)
        with self.subTest("a run of source_revision its test does not cite (NOT_RUN beside it)"):
            c = self.honest_fail()
            self.edit("tests", lambda by, _: by["TST-M0-001"].update(verdict="NOT_RUN", evidence_refs=[]))
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "uncited")
            rc, errors, out = self.gate_lines()
            self.assertIn(f"ERROR tests/TST-M0-001: {A1} is the newest run of source_revision {c[:8]} of this test (verdict FAIL); the record says NOT_RUN on []", errors, out)
        with self.subTest("the red team's C, one kind at a time"):
            for kind, fn, line in (
                    ("tests", lambda by, _: by["TST-M0-001"].update(requirement_ids=[]), "tests/TST-M0-001: requirement_ids lost REQ-M0-001"),
                    ("requirements", lambda by, _: by["REQ-M0-001"].update(test_ids=["TST-M0-002"]), "requirements/REQ-M0-001: test_ids lost TST-M0-001"),
                    ("work-items", lambda by, _: by["WP-00"].update(test_ids=["TST-M0-002"]), "work-items/WP-00: test_ids lost TST-M0-001"),
                    ("stages", lambda by, _: by["M0"].update(gate_evidence_refs=[A1]), "stages/M0: gate_evidence_refs lost TST-M0-002"),
                    ("stages", lambda by, _: by["M0"].update(exit_conditions=["x"]), "stages/M0: exit_conditions lost TST-M0-002")):
                with self.subTest(kind=kind, line=line):
                    c = self.import_and_checkpoint_c(wi_done=False, exit_conditions=["x", "TST-M0-002 passes"])
                    self.edit(kind, fn); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "narrowed")
                    rc, errors, out = self.gate_lines()
                    self.assertEqual(rc, 50, out)
                    self.assertIn(f"ERROR {line} (held at source_revision {c[:8]}; a claim may not shrink)", errors, out)

    # WP-197 (rt1b): a passed stage's exit condition naming a test by its full id holds that test.
    def test_a_passed_stage_whose_exit_condition_names_a_failing_test_is_refused(self):
        def records(verdict, named="TST-M9-001"):
            fresh_evidence(); r = base_records(); ev = self.passing_first_test(r)
            r["stages"][0].update(gate_status="passed", gate_evidence_refs=[ev], exit_conditions=["x", f"{named} passes"])
            r["stages"].append(dict(copy.deepcopy(r["stages"][0]), id="M9", gate_status="open", gate_evidence_refs=[], exit_conditions=["x"]))
            r["requirements"].append(dict(copy.deepcopy(r["requirements"][0]), id="REQ-M9-001", stage="M9", test_ids=["TST-M9-001"]))
            t = dict(copy.deepcopy(r["tests"][0]), id="TST-M9-001", requirement_ids=["REQ-M9-001"], verdict=verdict, evidence_refs=[])
            if verdict == "PASS":
                t["evidence_refs"] = [make_imported_evidence("TST-M9-001", name="20260102T000000Z-c9c9c9c9-001")]
            if verdict == "N/A":
                t["verdict_reason"] = "n/a"
            r["tests"].append(t); write_all(r)
        for verdict in ("FAIL", "NOT_RUN"):
            with self.subTest(verdict=verdict):
                records(verdict)
                self.assert_strict_error_plain_warning(f"stages/M0: passed but its exit condition names test TST-M9-001 whose verdict is {verdict}")
        for verdict in ("PASS", "N/A"):
            with self.subTest(control=verdict):
                records(verdict)
                self.assert_modes(0, None)
        with self.subTest("an id that is no test of docs/tests.json is not this rule's"):
            records("FAIL", named="TST-M9-404")
            self.assert_modes(0, None)

    # WP-197 (the examination before a close, rt1): a passed stage's requirements do not move out of
    # it after the evidence; a records-only commit gave REQ-M0-001 an open stage M9 and --gate passed.
    def move_req_to_m9(self, reopen=False):
        def stages(by, recs):
            recs.append(dict(copy.deepcopy(by["M0"]), id="M9", gate_status="open", gate_evidence_refs=[], exit_conditions=["x"]))
            if reopen:
                by["M0"]["gate_status"] = "open"
        self.edit("stages", stages)
        self.edit("requirements", lambda by, _: by["REQ-M0-001"].update(stage="M9"))
        git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records: REQ-M0-001 to M9")

    def test_gate_refuses_a_requirement_moved_out_of_a_stage_closed_after_source_revision(self):
        # WP-197 round 2 (the red team's rt5): M0 open at C, its requirement's test FAIL; one records
        # commit moves REQ-M0-001 to M9 and closes M0 passed. The move out with M0 left open passes
        # (test_gate_refuses_a_requirement_moved_out_of_a_passed_stage's control).
        def stage_open_fail():
            with unittest.mock.patch.object(self, "import_and_checkpoint_c", functools.partial(self.import_and_checkpoint_c, stage_open=True)):
                self.honest_fail()
        close = lambda by, _: by["M0"].update(gate_status="passed")
        with self.subTest("rt5: the move and the close in one records commit"):
            stage_open_fail(); self.edit("stages", close); self.move_req_to_m9()
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn("ERROR requirements/REQ-M0-001: its stage was M0 at source_revision and is M9 now, and M0 is passed "
                          "(a passed stage keeps the requirements it had at source_revision)", errors, out)
        with self.subTest("control: the close without the move is the passed-stage check's"):
            stage_open_fail(); self.edit("stages", close)
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records: M0 closed")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn("ERROR stages/M0: passed but test TST-M0-001 of REQ-M0-001 verdict is FAIL", errors, out)
            self.assertFalse([l for l in errors if l.startswith("ERROR requirements/")], out)

    def test_gate_refuses_a_requirement_moved_out_of_a_passed_stage(self):
        line = "ERROR requirements/REQ-M0-001: its stage was M0 at source_revision and is M9 now, and M0 is passed (a passed stage keeps the requirements it had at source_revision)"
        with self.subTest("rt1: M0 passed at C and at HEAD, its FAIL test's requirement moved to M9"):
            self.honest_fail(); self.move_req_to_m9()
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(line, errors, out)
        with self.subTest("control: the same move out of a stage open at C"):
            with unittest.mock.patch.object(self, "import_and_checkpoint_c", functools.partial(self.import_and_checkpoint_c, stage_open=True)):
                self.honest_fail()
            self.move_req_to_m9()
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("control: M0 re-opened in the same commit"):
            self.honest_fail(); self.move_req_to_m9(reopen=True)
            rc, errors, out = self.gate_lines()
            self.assertNotIn(line, errors, out)
        with self.subTest("a requirement removed outright is the claims rule's"):
            c = self.honest_fail()
            self.edit("requirements", lambda by, recs: recs.remove(by["REQ-M0-001"]))
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records: REQ-M0-001 removed")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR requirements/REQ-M0-001: held at source_revision {c[:8]}, absent at HEAD (a claim may not shrink)", errors, out)

    def test_the_honest_sequence_with_two_runs_of_c_passes_the_gate_at_both_records_commits(self):
        # round 5, the guard against a lock of the reset itself: C's committed records hold the work
        # item and the tests; two runs of C are imported (the second re-points TST-M0-001 to its newer
        # directory), the checkpoint writes C, a records commit; a close, a checkpoint, a commit.
        c = self.import_and_checkpoint_c(wi_done=False, second_run=True)
        t = {r["id"]: r for r in json.loads((TMP / "docs" / "tests.json").read_text())["records"]}
        self.assertEqual(t["TST-M0-001"]["evidence_refs"], [f"evidence/{self.A3}"])
        rc, errors, out = self.gate_lines()
        self.assertEqual((rc, errors), (0, []), out)
        self.edit("work-items", lambda by, _: by["WP-00"].update(status="done", status_history=["planned", "active", "done"], evidence_refs=[f"evidence/{self.A3}"]))
        self.assertEqual(self.checkpoint("the close"), c)
        git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records: the close")
        rc, errors, out = self.gate_lines()
        self.assertEqual((rc, errors), (0, []), out)

    def test_two_interleaved_runs_of_c_pass_the_gate_in_either_order_of_import(self):
        # WP-194 correction 6 (the first real cycle, 8e3039d817: --gate refused 4 lines after the
        # import of verify then mutants): each test cites its newest run after either order.
        for first in ("4242", "4343"):
            with self.subTest(first=first):
                self.import_and_checkpoint_c(wi_done=False, interleaved=first)
                t = {r["id"]: r for r in json.loads((TMP / "docs" / "tests.json").read_text())["records"]}
                self.assertEqual((t["TST-M0-001"]["evidence_refs"], t["TST-M0-002"]["evidence_refs"]), ([f"evidence/{self.A1}"], [f"evidence/{self.B2}"]))
                rc, errors, out = self.gate_lines()
                self.assertEqual((rc, errors), (0, []), out)
                api_reset(); shutil.rmtree(TMP / ".git", True)

    # round 5 (R5-4): a hardware record's evidence is a claim: under --gate a PASS run of one of its
    # tests, bound to source_revision, and no test it names is lost.
    def test_gate_holds_a_hardware_record_to_the_rules_of_a_claim(self):
        A1, A2 = f"evidence/{self.A1}", f"evidence/{self.A2}"
        def hw(test_ids, refs):
            (TMP / "docs" / "hardware.json").write_text(json.dumps({"schema_version": SV, "records": [
                {"id": "HW-X-01", "target": "t", "model": "m", "spec_source": "s", "driver": "d", "support_limits": "l", "test_ids": test_ids, "evidence_refs": refs}]}))
        with self.subTest("control: a PASS run of its own test"):
            first = self.state_repo(closed=True); hw(["TST-M0-001"], [A1]); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "hw")
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("a run of another test"):
            first = self.state_repo(closed=True); hw(["TST-M0-001"], [A2]); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "hw")
            rc, errors, out = self.gate_lines()
            self.assertIn(f"ERROR hardware/HW-X-01: rests on evidence {A2}, a run of TST-M0-002, not one of its tests ['TST-M0-001']", errors, out)
        with self.subTest("a run of another head"):
            first = self.state_repo(closed=True); hw(["TST-M0-001"], [A1]); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "hw")
            first = git_in_tmp("rev-parse", "HEAD~1")
            self.rehead(self.A1, head="b" * 40)
            rc, errors, out = self.gate_lines()
            self.assertTrue([l for l in errors if l.startswith(f"ERROR hardware/HW-X-01: evidence {A1} is a run of bbbbbbbb, not of source_revision ")], out)
        with self.subTest("a test it named at source_revision lost"):
            orig = write_all
            with unittest.mock.patch.object(sys.modules[__name__], "write_all", lambda recs: (orig(recs), hw(["TST-M0-001"], [A1]))):
                first = self.state_repo(closed=True)
            hw([], []); git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "hw narrowed")
            rc, errors, out = self.gate_lines()
            self.assertIn(f"ERROR hardware/HW-X-01: test_ids lost TST-M0-001 (held at source_revision {first[:8]}; a claim may not shrink)", errors, out)
        (TMP / "docs" / "hardware.json").unlink()

    # round 4 (R4-1, the red team's 1): a cited run directory is evidence/<run id> exactly.
    def test_gate_refuses_a_cited_run_directory_nested_in_another(self):
        self.addCleanup(api_reset)
        first = self.state_repo(closed=True); api_reset()
        api_freeze("ann-4242", [{"annotation_level": "notice", "title": "ci-evidence-manifest", "message": api_manifest()}])
        outer, inner = "20250101T000000Z-0e0e0e0e-001", "20260109T000000Z-0a0d0a0d-001"
        (TMP / "evidence" / outer).mkdir()
        (TMP / "evidence" / outer / "verdict.json").write_text(json.dumps({"test_id": "TST-M0-002", "verdict": "FAIL"}))
        shutil.move(str(TMP / make_imported_evidence("TST-M0-001", name=inner)), str(TMP / "evidence" / outer / inner))
        ref = f"evidence/{outer}/{inner}"; d = TMP / ref
        run = json.loads((d / "run.json").read_text()); run["ci"]["head_sha"] = first; (d / "run.json").write_text(json.dumps(run))
        (d / "stdout.log").write_text("hand-made, never ran")
        imp = json.loads((d / "import.json").read_text()); imp["head_sha"] = first; (d / "import.json").write_text(json.dumps(imp))
        for name in ("tests", "work-items"):
            p = TMP / "docs" / f"{name}.json"; data = json.loads(p.read_text()); data["records"][0]["evidence_refs"] = [ref]; p.write_text(json.dumps(data))
        git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "records: nested")
        rc, errors, out = self.gate_lines()
        self.assertEqual(rc, 50, out)
        for where in ("tests/TST-M0-001", "work-items/WP-00"):
            self.assertIn(f"ERROR {where}: evidence {ref}: a cited run directory is evidence/<run id> exactly (the gate binds it to its run's manifest)", errors, out)
        self.assertTrue([l for l in errors if l.startswith("ERROR run/4242: the committed directories of run 4242 (3) have manifest ")], out)

    # round 4 (R4-3, the red team's 3): a done item naming no test is WP-05 alone, frozen by id.
    def test_the_items_closed_naming_no_test_are_wp05_frozen_by_id(self):
        # round 5 (R5-3): its one record and that directory's two files, by their sha256
        self.assertEqual(project.NO_TEST_DONE, {"WP-05": ("evidence/ci/39090532071/jobs.json",
                                                          "8f26cdb05e98fe4b1eac03e22f9c2a11e69fa53b6655060618eb28f93af8969b",
                                                          "d2bf2e2bd0b79e327176e082a7248ca09eb41259fd2b4f1f8a6ed13cddb444c5")})

    def test_no_test_done_binds_wp05_to_its_one_record_and_its_bytes(self):
        self.two_items_citing_jobs(exempt=False)
        bound = {w: (self.JOBS[0], sha((TMP / self.JOBS[0]).read_bytes()), sha((TMP / self.JOBS[0]).parent.joinpath("run.json").read_bytes())) for w in ("WP-00", "WP-01")}
        with unittest.mock.patch.object(project, "NO_TEST_DONE", bound):
            for mode in ("--strict", "--gate"):
                rc, out = self.cli(mode)
                self.assertEqual(rc, 50, out)
                self.assertEqual([l for l in out.splitlines() if l.startswith("ERROR work-items")],
                                 [f"ERROR work-items/WP-01: done naming no test on ['{self.JOBS[1]}'], not on its one record {self.JOBS[0]} (NO_TEST_DONE)"], out)
            for f in ("jobs.json", "run.json"):
                with self.subTest(f):
                    p = (TMP / self.JOBS[0]).parent / f; old = p.read_bytes(); p.write_bytes(old + b" ")
                    rc, out = self.cli("--strict")
                    p.write_bytes(old)
                    self.assertIn(f"ERROR work-items/WP-00: {p.relative_to(TMP).as_posix()} has sha256 {sha(old + b' ')}, not {sha(old)} (NO_TEST_DONE)", out.splitlines(), out)

    def test_strict_and_gate_refuse_another_done_item_naming_no_test(self):
        if True:
            self.two_items_citing_jobs(exempt=False)
            for mode in ("--strict", "--gate"):
                rc, out = self.cli(mode)
                self.assertEqual(rc, 50, out)
                for wid in ("WP-00", "WP-01"):
                    self.assertIn(f"ERROR work-items/{wid}: done naming no test: only ['WP-05'] (NO_TEST_DONE, frozen by id) may close without a test of its own",
                                  out.splitlines(), out)

    def test_a_checkpoint_on_a_records_only_descendant_keeps_source_revision(self):
        with self.subTest("(i) R, a close, a checkpoint, R2: source_revision stays C and the gate passes"):
            c = self.import_and_checkpoint_c(wi_done=False)
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
            self.close_wp00()
            self.assertEqual(self.checkpoint("the close of WP-00"), c)
            # round 4 (R4-6): the line prints the revision it writes, HEAD beside it when they differ
            self.assertIn(f" rev={c[:8]} (HEAD {git_in_tmp('rev-parse', 'HEAD')[:8]}) dirty=", self.last_checkpoint)
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "R2: WP-00 done")
            rc, errors, out = self.gate_lines()
            self.assertEqual((rc, errors), (0, []), out)
        with self.subTest("(ii) the same close with no checkpoint: the derived position refuses it"):
            c = self.import_and_checkpoint_c(wi_done=False)
            self.close_wp00()
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "R2: WP-00 done, no checkpoint")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            st = json.loads((TMP / "docs" / "project-state.json").read_text())
            pos = project.derive_position(json.loads((TMP / "docs" / "work-items.json").read_text())["records"],
                                          json.loads((TMP / "docs" / "requirements.json").read_text())["records"], project.read_plan_order())
            self.assertIn(f"ERROR project-state: current_task WP-00 ({st['next_action']}) but the records and the owner's order give "
                          f"{pos['current_task']} ({pos['next_action']}) (checkpoint pending)", errors, out)
        with self.subTest("(iii) a code commit after R, then a checkpoint: HEAD is written and the runs of C are refused"):
            c = self.import_and_checkpoint_c(wi_done=False)
            (TMP / "tools").mkdir(exist_ok=True); (TMP / "tools" / "x.py").write_text("y = 1\n"); self.addCleanup(shutil.rmtree, TMP / "tools", True)
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "one code line")
            head = git_in_tmp("rev-parse", "HEAD")
            self.assertEqual(self.checkpoint("after a code line"), head)
            self.assertIn(f" rev={head[:8]} dirty=", self.last_checkpoint)
            git_in_tmp("add", "-A"); git_in_tmp("commit", "-q", "-m", "checkpoint of the code line")
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR tests/TST-M0-001: evidence evidence/{self.A1} is a run of {c[:8]}, not of source_revision {head[:8]} "
                          "(a verdict a passed stage or a done item rests on is of the checkpointed commit)", errors, out)
        with self.subTest("(iv) source_revision not an ancestor of HEAD (a rewritten history): HEAD is written"):
            c = self.import_and_checkpoint_c(wi_done=False)
            git_in_tmp("checkout", "-q", "--orphan", "rewritten"); git_in_tmp("commit", "-q", "-m", "a rewritten root")
            head = git_in_tmp("rev-parse", "HEAD")
            self.assertNotEqual(head, c)
            self.assertEqual(self.checkpoint("on a rewritten history"), head)

    # WP-194 round 2 (R4): each direction of the binding with a run cited only that way, and the
    # head compared whole.
    def test_gate_binds_a_run_cited_only_one_way(self):
        def edit(name, fn):
            d = json.loads((TMP / "docs" / f"{name}.json").read_text()); fn(d["records"]); (TMP / "docs" / f"{name}.json").write_text(json.dumps(d))
        ways = {
            "a done item's test": lambda: edit("work-items", lambda w: w[0].update(status="done", status_history=["planned", "active", "done"],
                                                                                     test_ids=["TST-M0-001", "TST-M0-002"], evidence_refs=[f"evidence/{self.A2}"])),
            "requirement -> test": lambda: (edit("stages", lambda st: st[0].update(gate_status="passed", gate_evidence_refs=[f"evidence/{self.A2}"])),
                                            edit("tests", lambda t: t[0].update(requirement_ids=[]))),
            "test -> requirement": lambda: (edit("stages", lambda st: st[0].update(gate_status="passed", gate_evidence_refs=[f"evidence/{self.A2}"])),
                                            edit("requirements", lambda q: q[0].update(test_ids=["TST-M0-002"]))),
        }
        for way, make in ways.items():
            with self.subTest(way, control=True):
                self.state_repo(); make()
                rc, errors, out = self.gate_lines()
                self.assertFalse([l for l in errors if "is a run of" in l], out)
            with self.subTest(way):
                first = self.state_repo(); make()
                self.rehead(self.A1, head="b" * 40)
                rc, errors, out = self.gate_lines()
                self.assertEqual(rc, 50, out)
                self.assertIn(f"ERROR tests/TST-M0-001: evidence evidence/{self.A1} is a run of bbbbbbbb, not of source_revision {first[:8]} "
                              "(a verdict a passed stage or a done item rests on is of the checkpointed commit)", errors, out)
        with self.subTest("a head sharing source_revision's first 8 characters is another head"):
            first = self.state_repo(closed=True)
            self.rehead(self.A1, head=first[:8] + ("0" * 32 if first[8:] != "0" * 32 else "1" * 32))
            rc, errors, out = self.gate_lines()
            self.assertEqual(rc, 50, out)
            self.assertTrue([l for l in errors if l.startswith(f"ERROR tests/TST-M0-001: evidence evidence/{self.A1} is a run of ")], out)

    # WP-194 round 2 (R5): a done item's run is a PASS run of one of its own tests, but for the 18
    # items frozen by id, which still need a PASS run of a test the records hold.
    FROZEN_18 = frozenset({"WP-09", "WP-10", "WP-13", "WP-14", "WP-15", "WP-16", "WP-17", "WP-18", "WP-19", "WP-20", "WP-22", "WP-24",
                           "WP-27", "WP-30", "WP-31", "WP-42", "WP-44", "WP-38"})

    def test_the_own_test_exemption_is_the_18_items_frozen_by_id(self):
        self.assertEqual(len(self.FROZEN_18), 18)
        self.assertEqual(project.OWN_TEST_EXEMPT, self.FROZEN_18)
        self.assertIsInstance(project.OWN_TEST_EXEMPT, frozenset)

    def test_strict_refuses_a_done_item_on_a_run_of_a_test_that_is_not_its_own(self):
        def setup(wid):
            self.closed_on(wi_refs=["RUN"])
            r = json.loads((TMP / "docs" / "tests.json").read_text())
            t2 = copy.deepcopy(r["records"][0]); t2.update(id="TST-M0-002", evidence_refs=[make_imported_evidence("TST-M0-002", name="20260108T000000Z-0e0e0e0e-001")])
            r["records"].append(t2); (TMP / "docs" / "tests.json").write_text(json.dumps(r))
            w = json.loads((TMP / "docs" / "work-items.json").read_text())
            w["records"][0]["id"] = wid; w["records"][0]["evidence_refs"].append("evidence/20260108T000000Z-0e0e0e0e-001")
            (TMP / "docs" / "work-items.json").write_text(json.dumps(w))
        for wid, frozen in (("WP-00", False), ("WP-71", False), ("WP-09", True), ("WP-38", True)):
            with self.subTest(wid=wid):
                setup(wid)
                rc, errors, out = self.strict_lines()
                line = f"ERROR work-items/{wid}: done on evidence evidence/20260108T000000Z-0e0e0e0e-001, a run of TST-M0-002, not one of its tests ['TST-M0-001']"
                if frozen:
                    self.assertFalse([l for l in errors if "not one of its tests" in l], out)
                else:
                    self.assertEqual(rc, 50, out)
                    self.assertIn(line, errors, out)
        with self.subTest("a frozen item still needs a run of a test the records hold"):
            setup("WP-09")
            e = make_imported_evidence("TST-Z9", name="20260106T000000Z-f0f0f0f0-001")
            w = json.loads((TMP / "docs" / "work-items.json").read_text()); w["records"][0]["evidence_refs"].append(e); (TMP / "docs" / "work-items.json").write_text(json.dumps(w))
            rc, errors, out = self.strict_lines()
            self.assertEqual(rc, 50, out)
            self.assertIn(f"ERROR work-items/WP-09: done on evidence {e}, a run of TST-Z9, a test the records do not hold", errors, out)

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
                # round 5 (R5-1): the run is of source_revision (the scratch checkpoint binds every run): it binds a test the records lack
                self.assertEqual([l for l in errors if not re.fullmatch(rf"ERROR {gone}: a run of source_revision [0-9a-f]{{8}} of TST-M9-GONE, a test the records do not hold", l)],
                                 [f"ERROR stages/{stale_in}: gate evidence {gone} is a run of TST-M9-GONE, a test the records do not hold"], out)
                self.assertEqual(len(errors), 2, out)
                # WP-194 (C2): under --strict too, in its own words
                self.assert_modes(50, f"ERROR stages/{stale_in}: passed on gate evidence {gone}, a run of TST-M9-GONE, a test the records do not hold", modes=("--strict",))
                self.assert_modes(0, None, modes=(None,))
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
