#!/usr/bin/env python3
"""TST-M0-007 (REQ-M0-006, WP-65): evidence provenance and the checked import.

Every CI-imported PASS verdict before 2026-11-09 carried worker="interactive-agent" and
dirty_state=true, and two cancelled verify runs had published evidence branches that
`import-ci-evidence` would have adopted (docs/PLAN-ANSWER.md §2.8). This test pins:

  - evidence-run 1.1.0: a closed worker enumeration, an optional `ci` object the runner writes,
    `dirty_paths`; 1.0.0 stays valid (the 149 existing verdicts);
  - write_run under GITHUB_ACTIONS=true records worker=verification-runner and the run's `ci`
    identity; source_identity ignores evidence/, build/ and state/ and names the dirty paths;
  - the validator: a 1.1.0 PASS verdict without import.json is an error under --strict (a warning
    otherwise) whatever worker the run declares, unless the evidence is native to the validating
    CI run; a present import.json is a complete receipt (its own schema) matching the run's ci
    identity on run id, attempt, head sha and workflow, for every worker and verdict, and a
    malformed receipt is a named error; 1.0.0 evidence without import.json is one aggregated
    warning, never an error;
  - the writer: dirty_state and dirty_paths are taken once when the run begins, so the records a
    run writes while attaching its own verdicts never make it dirty; paths with spaces or
    non-ASCII letters are named as they are;
  - the import: the GitHub run must be completed/success, from verify or mutants, with a head
    that is an ancestor of HEAD, and the id well-formed; anything else, or a missing gh, imports
    nothing and leaves no directory; a successful import writes import.json beside an
    untouched run.json and checks out of the branch only the new run directories (WP-151).
"""
import atexit, contextlib, copy, re, hashlib, importlib.util, io, json, os, shutil, stat, subprocess, sys, tempfile, unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TMP = Path(tempfile.mkdtemp(prefix="nawah-provenance-"))
atexit.register(shutil.rmtree, TMP, True)  # round 4 (R4-7): removed when the module's tests end
_prev_root = os.environ.get("NAWAH_ROOT")
os.environ["NAWAH_ROOT"] = str(TMP)
_spec = importlib.util.spec_from_file_location("project_provenance_tmp", REPO / "tools" / "project.py")
project = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(project)
if _prev_root is None:
    del os.environ["NAWAH_ROOT"]
else:
    os.environ["NAWAH_ROOT"] = _prev_root
project.SCRATCH = None
# The copy's oracle source (WP-92) holds the fixture's one host case, whose record and
# verdict.json carry the same text, so the oracle rules hold on every set built here.
REAL_HOST_SUITES = project.HOST_SUITES  # WP-195: the real cases, whose inputs the GoverningInputs cases derive
project.HOST_SUITES = {"M0": [{"id": "TST-M0-001", "command": ["true"], "oracle": "exit 0", "inputs": [], "input_globs": []}]}
SV = "1.0.0"
RUN_SV = "1.1.0"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def base_records():
    req = {"id": "REQ-M0-001", "statement": "s", "rationale": "r", "source": "prompt 3.2 §1", "origin": "user_requirement",
           "priority": "must", "release": "R1", "stage": "M0", "dependencies": [], "contract_refs": [], "failure_cases": ["f"],
           "acceptance": "a", "test_ids": ["TST-M0-001"], "implementation_status": "planned", "evidence_refs": []}
    stage = {"id": "M0", "name": "bootstrap", "depends_on": [], "entry_conditions": ["e"], "exit_conditions": ["x"], "gate_status": "open"}
    wi = {"id": "WP-00", "stage": "M0", "requirement_ids": ["REQ-M0-001"], "depends_on": [], "inputs": ["i"], "files": ["docs/ENVIRONMENT.md"],
          "contract_refs": [], "actions": ["a"], "acceptance": "a", "test_ids": ["TST-M0-001"], "commands": ["x"],
          "status": "planned", "status_history": ["planned"], "evidence_refs": [], "blocker": None}
    tst = {"id": "TST-M0-001", "requirement_ids": ["REQ-M0-001"], "layer": "host_unit", "oracle": "exit 0", "command": "x", "verdict": "NOT_RUN", "evidence_refs": []}
    return {"requirements": [req], "stages": [stage], "work-items": [wi], "tests": [tst]}


def write_all(recs):
    docs = TMP / "docs"
    if docs.exists():
        shutil.rmtree(docs)
    shutil.copytree(REPO / "docs" / "schemas", docs / "schemas")
    for name, lst in recs.items():
        (docs / f"{name}.json").write_text(json.dumps({"schema_version": SV, "records": lst}, ensure_ascii=False, indent=1))
    (docs / "ENVIRONMENT.md").write_text("x")
    shutil.copy(REPO / "docs" / "automation.json", docs / "automation.json")


def make_evidence(run_sv=RUN_SV, worker="test", ci=None, import_json=None, verdict="PASS"):
    d = TMP / "evidence" / "20260101T000000Z-deadbeef-001"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    inputs = {"docs/ENVIRONMENT.md": sha((TMP / "docs/ENVIRONMENT.md").read_bytes())}
    combined = sha("\n".join(f"{k}={v}" for k, v in sorted(inputs.items())).encode())
    run = {"schema_version": run_sv, "run_id": d.name, "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:00:01+00:00",
           "source_revision": "deadbeef", "dirty_state": False, "host": {}, "target": "host", "worker": worker, "purpose": "unit",
           "commands": ["x"], "exit_code": 0}
    if ci is not None:
        run["ci"] = ci
    v = {"schema_version": SV, "run_id": d.name, "test_id": "TST-M0-001", "verdict": verdict, "oracle": "exit 0", "expected": "e", "observed": "o",
         "inputs_digest": combined, "inputs": inputs, "claim_tag": "source_backed_fact"}
    (d / "run.json").write_text(json.dumps(run)); (d / "verdict.json").write_text(json.dumps(v)); (d / "digests.json").write_text(json.dumps(inputs))
    for f in ("command.txt", "stdout.log", "stderr.log"):
        (d / f).write_text("")
    (d / "exit_code").write_text("0\n")
    if import_json is not None:
        (d / "import.json").write_text(json.dumps(import_json))
    return f"evidence/{d.name}"


CI = {"run_id": "42", "run_attempt": 1, "workflow": "verify", "event": "pull_request", "sha": "cafe", "head_sha": "deadbeef", "ref": "refs/pull/1/merge"}
IMPORT = {"ci_run_id": "42", "conclusion": "success", "head_sha": "deadbeef", "event": "pull_request", "run_attempt": 1, "workflow": "verify",
          "evidence_branch_commit": "feed", "imported_at": "2026-01-02T00:00:00+00:00", "importer": {"worker": "test", "identity": "t"}}


import contextlib


@contextlib.contextmanager
def ci_env(**values):
    """GITHUB_ACTIONS=true plus the given GitHub variables; the others unset. Restored on exit."""
    keys = ("GITHUB_ACTIONS", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA")
    saved = {k: os.environ.get(k) for k in keys}
    for k in keys:
        os.environ.pop(k, None)
    os.environ["GITHUB_ACTIONS"] = "true"
    defaults = {"GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "cafe"} if "GITHUB_RUN_ID" in values and values["GITHUB_RUN_ID"] else {}
    for k, v in {**defaults, **values}.items():
        os.environ[k] = v
    try:
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def done_records(ref):
    recs = base_records()
    recs["tests"][0].update(verdict="PASS", evidence_refs=[ref])
    recs["work-items"][0].update(status="done", status_history=["planned", "active", "done"], evidence_refs=[ref])
    recs["requirements"][0].update(implementation_status="verified_in_scope", evidence_refs=[ref])
    return recs


def cited_records(ref, verdict):
    """The test cites the run with the given verdict; the work item stays planned."""
    recs = base_records()
    recs["tests"][0].update(verdict=verdict, evidence_refs=[ref])
    return recs


class RunSchema(unittest.TestCase):
    def validate(self, recs):
        write_all(recs)
        return project.validate_records(verbose=False)

    def validate_strict(self, recs):
        write_all(recs)
        return project.validate_records(verbose=False, strict=True)

    def test_1_1_0_run_with_ci_object_is_valid(self):
        write_all(base_records())
        ref = make_evidence(worker="verification-runner", ci=CI, import_json=IMPORT)
        self.assertEqual(self.validate(done_records(ref)), project.E_OK)

    def test_the_schema_ties_ci_to_the_runner_and_to_1_1_0(self):
        """PLAN-ANSWER §2.8 REL-1 promised the version pattern with if/then (the audit of 77d48c91
        found none): a verification-runner run must carry ci, and a 1.0.0 run cannot."""
        write_all(base_records())
        ref = make_evidence(worker="verification-runner", import_json=IMPORT)  # the runner, no ci
        self.assertNotEqual(self.validate(done_records(ref)), project.E_OK)
        write_all(base_records())
        ref = make_evidence(run_sv=SV, worker="interactive-agent", ci=CI)  # 1.0.0 with ci
        self.assertNotEqual(self.validate(done_records(ref)), project.E_OK)
        write_all(base_records())
        ref = make_evidence(worker="interactive-agent")  # 1.1.0 off the runner: ci optional
        self.assertEqual(self.validate(done_records(ref)), project.E_OK)

    def test_1_0_0_run_stays_valid(self):
        write_all(base_records())
        ref = make_evidence(run_sv=SV, worker="interactive-agent")
        self.assertEqual(self.validate_strict(done_records(ref)), project.E_OK)

    def test_worker_outside_the_enumeration_is_rejected(self):
        write_all(base_records())
        ref = make_evidence(worker="somebody")
        self.assertNotEqual(self.validate(done_records(ref)), project.E_OK)
        # at 1.0.0 too, where nothing but the enumeration can reject it (at 38df3fe2 this test
        # passed because 1.1.0 itself was rejected; the audit of 77d48c91 found it never red
        # for its own reason)
        ref = make_evidence(run_sv=SV, worker="somebody")
        self.assertNotEqual(self.validate(done_records(ref)), project.E_OK)
        ref = make_evidence(run_sv=SV, worker="interactive-agent")
        self.assertEqual(self.validate(done_records(ref)), project.E_OK)

    def test_a_1_1_0_pass_from_any_worker_without_import_json_is_a_strict_error(self):
        """The rule binds the evidence, not the worker's own word (ADR-0026 rejected REL-1 B, the
        self-claim): a 1.1.0 PASS that was not adopted through the checked import is a strict
        error whether run.json says interactive-agent, test or verification-runner. Local runs
        belong in scratch evidence; a committed one must come through the import."""
        for worker in ("interactive-agent", "test"):
            write_all(base_records())
            ref = make_evidence(worker=worker)
            self.assertEqual(self.validate(done_records(ref)), project.E_OK, worker)  # a warning
            self.assertNotEqual(self.validate_strict(done_records(ref)), project.E_OK, worker)  # an error
            self.assertNotEqual(self.validate_strict(cited_records(ref, "PASS")), project.E_OK, worker)
        # a FAIL needs no receipt: it adopts nothing
        write_all(base_records())
        ref = make_evidence(worker="interactive-agent", verdict="FAIL")
        self.assertEqual(self.validate_strict(cited_records(ref, "FAIL")), project.E_OK)

    def test_a_mismatching_receipt_is_an_error_for_any_worker_and_verdict(self):
        """A present import.json is checked whatever the worker and the verdict (the audit of
        77d48c91: an interactive-agent run with ci.run_id 42 and a receipt naming 99, and a
        runner FAIL with the same receipt, both passed)."""
        write_all(base_records())
        ref = make_evidence(worker="interactive-agent", ci=CI, import_json=dict(IMPORT, ci_run_id="99"))
        self.assertNotEqual(self.validate(cited_records(ref, "PASS")), project.E_OK)
        write_all(base_records())
        ref = make_evidence(worker="verification-runner", ci=CI, import_json=dict(IMPORT, ci_run_id="99"), verdict="FAIL")
        self.assertNotEqual(self.validate(cited_records(ref, "FAIL")), project.E_OK)
        write_all(base_records())
        ref = make_evidence(worker="interactive-agent", import_json=IMPORT)  # a receipt for a run with no ci identity
        self.assertNotEqual(self.validate(cited_records(ref, "PASS")), project.E_OK)

    def test_a_receipt_is_a_complete_record_matching_the_runs_attempt_head_and_workflow(self):
        """import.json has a schema of its own (docs/schemas/evidence-import.schema.json): every field
        the importer writes is required, the conclusion is success, the workflow is verify or
        mutants, and the attempt, head sha and workflow equal the run's ci identity."""
        write_all(base_records())
        good = make_evidence(worker="verification-runner", ci=CI, import_json=IMPORT)
        self.assertEqual(self.validate_strict(done_records(good)), project.E_OK)
        bad = [
            {k: v for k, v in IMPORT.items() if k != "importer"},
            {k: v for k, v in IMPORT.items() if k != "workflow"},
            dict(IMPORT, conclusion="cancelled"),
            dict(IMPORT, workflow="release"),
            dict(IMPORT, run_attempt=2),
            dict(IMPORT, head_sha="beef"),
            dict(IMPORT, importer={"worker": "somebody", "identity": "t"}),
            {"ci_run_id": "42"},
        ]
        for imp in bad:
            write_all(base_records())
            ref = make_evidence(worker="verification-runner", ci=CI, import_json=imp)
            self.assertNotEqual(self.validate(done_records(ref)), project.E_OK, json.dumps(imp))

    def test_a_malformed_or_non_object_import_json_is_a_named_error_not_a_crash(self):
        """A file that is not a receipt must not stand in for one: broken JSON, and JSON that is
        not an object (null above all, which a naive 'is not None' check would wave through and
        thereby exempt a non-native PASS from the missing-receipt rule)."""
        for text in ("{", "null", "[]", '"x"', "1"):
            write_all(base_records())
            ref = make_evidence(worker="verification-runner", ci=CI)
            (TMP / ref / "import.json").write_text(text)
            self.assertEqual(self.validate(done_records(ref)), project.E_VALIDATION, text)
            self.assertEqual(self.validate_strict(done_records(ref)), project.E_VALIDATION, text)

    def test_runner_pass_without_import_json_is_a_strict_error(self):
        write_all(base_records())
        ref = make_evidence(worker="verification-runner", ci=CI)
        self.assertEqual(self.validate(done_records(ref)), project.E_OK)  # a warning
        self.assertNotEqual(self.validate_strict(done_records(ref)), project.E_OK)  # an error

    def test_native_evidence_of_the_current_ci_run_needs_no_import_json(self):
        """On the runner the evidence is produced, not adopted: the strict step of verify runs on the
        same tree before any import exists. The exemption holds only while GITHUB_RUN_ID equals the
        run's own ci.run_id; a committed verification-runner PASS without import.json fails on CI,
        because that CI run has another id."""
        write_all(base_records())
        ref = make_evidence(worker="verification-runner", ci=CI)  # ci.run_id "42", no import.json
        with ci_env(GITHUB_RUN_ID="42"):
            self.assertEqual(self.validate_strict(done_records(ref)), project.E_OK)
        with ci_env(GITHUB_RUN_ID="43"):
            self.assertNotEqual(self.validate_strict(done_records(ref)), project.E_OK)
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="2"):  # same number, another attempt
            self.assertNotEqual(self.validate_strict(done_records(ref)), project.E_OK)
        with ci_env(GITHUB_RUN_ID="42", GITHUB_SHA="beef"):  # same number, another commit
            self.assertNotEqual(self.validate_strict(done_records(ref)), project.E_OK)

    def test_a_mismatching_receipt_is_an_error_even_inside_the_same_run(self):
        """A present import.json is always checked: the native exemption covers only its absence
        (the independent auditor's finding on 68d72a5e: a receipt naming 43 passed under run 42)."""
        write_all(base_records())
        ref = make_evidence(worker="verification-runner", ci=CI, import_json=dict(IMPORT, ci_run_id="43"))
        with ci_env(GITHUB_RUN_ID="42"):
            self.assertNotEqual(self.validate_strict(done_records(ref)), project.E_OK)
            self.assertNotEqual(self.validate(done_records(ref)), project.E_OK)

    def test_a_missing_identity_is_never_native(self):
        """GITHUB_ACTIONS=true with no run id, and a run.json with no ci: two empty strings are not
        a match, so the runner PASS without import.json stays a strict error."""
        write_all(base_records())
        ref = make_evidence(worker="verification-runner", ci=dict(CI, run_id=""))  # an empty run id
        with ci_env():
            self.assertNotEqual(self.validate_strict(done_records(ref)), project.E_OK)
        with ci_env(GITHUB_RUN_ID=""):
            self.assertNotEqual(self.validate_strict(done_records(ref)), project.E_OK)

    def test_import_run_id_must_match_the_runs_ci_identity(self):
        write_all(base_records())
        ref = make_evidence(worker="verification-runner", ci=CI, import_json=dict(IMPORT, ci_run_id="43"))
        self.assertNotEqual(self.validate(done_records(ref)), project.E_OK)


class RunWriter(unittest.TestCase):
    def setUp(self):
        self.d = TMP / "runs" / "w"
        if self.d.exists():
            shutil.rmtree(self.d)
        self.d.mkdir(parents=True)

    def test_write_run_on_github_actions_records_the_runner_and_its_ci_identity(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_RUN_ID": "4242", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_WORKFLOW": "verify",
               "GITHUB_EVENT_NAME": "pull_request", "GITHUB_SHA": "cafe", "GITHUB_REF": "refs/pull/1/merge"}
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            project.write_run(self.d, "rid", "host", "unit", ["x"], 0, "2026-01-01T00:00:00+00:00")
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        run = json.loads((self.d / "run.json").read_text())
        self.assertEqual(run["schema_version"], RUN_SV)
        self.assertEqual(run["worker"], "verification-runner")
        self.assertEqual(run["ci"]["run_id"], "4242")
        self.assertEqual(run["ci"]["run_attempt"], 2)
        self.assertEqual(run["ci"]["workflow"], "verify")
        self.assertEqual(run["ci"]["event"], "pull_request")
        self.assertEqual(run["ci"]["sha"], "cafe")
        self.assertIn("dirty_paths", run)

    def test_write_run_off_the_runner_is_the_interactive_agent(self):
        os.environ.pop("GITHUB_ACTIONS", None)
        project.write_run(self.d, "rid", "host", "unit", ["x"], 0, "2026-01-01T00:00:00+00:00")
        run = json.loads((self.d / "run.json").read_text())
        self.assertEqual(run["worker"], "interactive-agent")
        self.assertNotIn("ci", run)

    def test_write_run_records_the_gate_shard_count_it_ran_under(self):
        # L-023 (WP-152): NAWAH_GATE_SHARDS on job g's gate step turns TST-M6-MUTANTS's unchanged
        # command into the merge of the shard reports, so the run's own record says it ran under
        # it, in notes (a field evidence-run already has), whatever its value (an empty or bad one
        # is refused by the merge, and recorded as seen); a caller's note is kept before it, and a
        # run without it carries no note.
        note = "environment NAWAH_GATE_SHARDS={} (a mutation gate's command merges its shard reports, tests/mutants.py; L-023)"
        old = os.environ.get("NAWAH_GATE_SHARDS")
        try:
            for value, given, want in (("6", None, note.format("6")), ("", None, note.format("")),
                                       ("6", "baseline", "baseline; " + note.format("6"))):
                os.environ["NAWAH_GATE_SHARDS"] = value
                project.write_run(self.d, "rid", "host", "unit", ["x"], 0, "2026-01-01T00:00:00+00:00", notes=given)
                run = json.loads((self.d / "run.json").read_text())
                self.assertEqual(run.get("notes"), want, (value, given))
                self.assertEqual(run["commands"], ["x"], "the command stays the case's own")
            os.environ.pop("NAWAH_GATE_SHARDS")
            project.write_run(self.d, "rid", "host", "unit", ["x"], 0, "2026-01-01T00:00:00+00:00")
            self.assertNotIn("notes", json.loads((self.d / "run.json").read_text()))
        finally:
            if old is None:
                os.environ.pop("NAWAH_GATE_SHARDS", None)
            else:
                os.environ["NAWAH_GATE_SHARDS"] = old


class SourceIdentity(unittest.TestCase):
    """source_identity in a scratch repository rooted at TMP/ident."""

    def setUp(self):
        self.root = TMP / "ident"
        if self.root.exists():
            shutil.rmtree(self.root)
        self.root.mkdir()
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(TMP), "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        self.git("init", "-q")
        (self.root / "kernel").mkdir(); (self.root / "kernel" / "a.rs").write_text("fn a() {}\n")
        (self.root / ".gitignore").write_text("build/\n")
        self.git("add", "-A"); self.git("commit", "-q", "-m", "base")
        self.old_root = project.ROOT
        project.ROOT = self.root

    def tearDown(self):
        project.ROOT = self.old_root
        project.RUN_TREE = None

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, env=self.env, check=True, capture_output=True)

    def test_a_run_is_not_dirty_on_the_records_it_writes_itself(self):
        """attach_evidence rewrites docs/tests.json, requirements.json and work-items.json while a
        suite runs, so a tree clean at the start would read dirty from the second case on (the
        audit of 77d48c91, gap 3). The run's identity is taken once, when the run begins."""
        (self.root / "docs").mkdir(); (self.root / "docs" / "tests.json").write_text("{}\n")
        self.git("add", "-A"); self.git("commit", "-q", "-m", "records")
        d = TMP / "runs" / "baseline"
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
        project.RUN_TREE = None
        project.begin_run()
        (self.root / "docs" / "tests.json").write_text('{"verdict": "PASS"}\n')  # what attach_evidence does
        project.write_run(d, "rid", "host", "unit", ["x"], 0, "2026-01-01T00:00:00+00:00")
        run = json.loads((d / "run.json").read_text())
        self.assertFalse(run["dirty_state"])
        self.assertEqual(run["dirty_paths"], [])
        # a source change before the run begins is dirty and named
        project.RUN_TREE = None
        (self.root / "kernel" / "a.rs").write_text("fn a() { b() }\n")
        project.begin_run()
        project.write_run(d, "rid", "host", "unit", ["x"], 0, "2026-01-01T00:00:00+00:00")
        run = json.loads((d / "run.json").read_text())
        self.assertTrue(run["dirty_state"])
        self.assertEqual(run["dirty_paths"], ["docs/tests.json", "kernel/a.rs"])

    def test_paths_with_spaces_or_arabic_letters_are_named_unquoted(self):
        """git status without -z quotes such paths ("kernel/a b.rs", octal escapes for Arabic), so
        the exclusion and the names were wrong for them (the audit of 77d48c91, gap 10)."""
        (self.root / "kernel" / "a b.rs").write_text("fn b() {}\n")
        (self.root / "kernel" / "ملف.rs").write_text("fn c() {}\n")
        (self.root / "evidence" / "a b").mkdir(parents=True); (self.root / "evidence" / "a b" / "run.json").write_text("{}")
        self.assertEqual(project.dirty_paths(), ["kernel/a b.rs", "kernel/ملف.rs"])
        self.git("mv", "kernel/a.rs", "kernel/renamed.rs")
        self.assertEqual(project.dirty_paths(), ["kernel/a b.rs", "kernel/renamed.rs", "kernel/ملف.rs"])

    def test_untracked_evidence_does_not_make_the_tree_dirty(self):
        (self.root / "evidence" / "r1").mkdir(parents=True); (self.root / "evidence" / "r1" / "run.json").write_text("{}")
        (self.root / "state").mkdir(); (self.root / "state" / "x").write_text("x")
        rev, dirty = project.source_identity()
        self.assertFalse(dirty)
        self.assertEqual(project.dirty_paths(), [])

    def test_a_modified_tracked_file_or_a_new_source_file_is_dirty_and_named(self):
        (self.root / "kernel" / "a.rs").write_text("fn a() { b() }\n")
        (self.root / "kernel" / "b.rs").write_text("fn b() {}\n")
        rev, dirty = project.source_identity()
        self.assertTrue(dirty)
        self.assertEqual(project.dirty_paths(), ["kernel/a.rs", "kernel/b.rs"])


REPO_NAME = "ccq9/nawah-os"
# The fake gh: a stand-in for GitHub's API that serves the JSON files fake_gh writes beside it, logs
# each call, fails a call whose file has a `.fail` twin, and refuses any other call.
FAKE_GH = r"""#!/usr/bin/env python3
import pathlib, re, sys
b = pathlib.Path(__file__).resolve().parent
a = " ".join(sys.argv[1:])
with open(b / "calls.log", "a") as log:
    log.write(a + "\n")
def out(name, empty):
    if (b / (name + ".fail")).exists():
        sys.stderr.write("HTTP 502: Bad Gateway\n"); sys.exit(1)
    p = b / name
    sys.stdout.write(p.read_text() if p.exists() else empty)
m = re.fullmatch(r"api repos/\{owner\}/\{repo\}/actions/runs/([0-9]+)/jobs\?filter=latest&per_page=100&page=([0-9]+)", a)
if m:
    out(f"jobs-{m[2]}.json", '{"jobs": []}'); sys.exit(0)
m = re.fullmatch(r"api repos/\{owner\}/\{repo\}/check-runs/([0-9]+)/annotations\?per_page=100&page=([0-9]+)", a)
if m:
    out(f"ann-{m[1]}-{m[2]}.json", "[]"); sys.exit(0)
if re.fullmatch(r"api repos/\{owner\}/\{repo\}/actions/runs/([0-9]+)", a):
    out("run.json", ""); sys.exit(0)
sys.stderr.write("unexpected gh call: " + a + "\n"); sys.exit(2)
"""


def manifest_of(dirs):
    """sha256 of the sorted lines `<dir>/<file> <sha256>` of every file of the directories but
    their import.json (WP-194 round 2), each line ending in a newline."""
    lines = []
    for d in dirs:
        for f in d.rglob("*"):
            rel = f.relative_to(d).as_posix()
            if f.is_file() and rel != "import.json":
                lines.append(f"{d.name}/{rel} {sha(f.read_bytes())}")
    return sha("".join(l + "\n" for l in sorted(lines)).encode())



class CheckedImport(unittest.TestCase):
    """import-ci-evidence against a fake origin and a fake gh on PATH."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="nawah-import-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        base = self.base
        self.bin = base / "bin"; self.bin.mkdir()
        self.env = {"PATH": f"{self.bin}:{os.environ.get('PATH', '/usr/bin:/bin')}", "HOME": str(base), "TMPDIR": str(base / "tmp"), "GH_REPO": REPO_NAME,
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        (base / "tmp").mkdir()
        self.git(base, "init", "-q", "--bare", "origin")
        # the project root with one commit; the runner's head is that commit
        self.root = base / "root"
        self.git(base, "init", "-q", "root")
        (self.root / "evidence").mkdir(); (self.root / "README").write_text("r")
        # the two workflow files the import accepts by their literal path (WP-194, A1)
        wf = self.root / ".github" / "workflows"; wf.mkdir(parents=True)
        (wf / "verify.yml").write_text("name: verify\n"); (wf / "mutants.yml").write_text("name: mutants\n")
        self.git(self.root, "add", "-A"); self.git(self.root, "commit", "-q", "-m", "base")
        self.head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.root, env=self.env, capture_output=True, text=True, check=True).stdout.strip()
        self.git(self.root, "remote", "add", "origin", str(base / "origin"))
        # the runner's evidence branch
        work = base / "work"
        self.git(base, "init", "-q", "work")
        self.run_dir = work / "evidence" / "20260101T000000Z-deadbeef-001"
        self.run_dir.mkdir(parents=True)
        (self.run_dir / "verdict.json").write_text(json.dumps({"test_id": "TST-X", "verdict": "PASS"}))
        self.run_json = json.dumps({"run_id": self.run_dir.name, "worker": "verification-runner",
                                    "ci": {"run_id": "42", "run_attempt": 1, "workflow": "verify", "event": "pull_request", "sha": "cafe", "head_sha": self.head, "ref": "x"}})
        (self.run_dir / "run.json").write_text(self.run_json)
        self.git(work, "checkout", "-q", "-b", "ci-evidence/42")
        self.git(work, "add", "-A"); self.git(work, "commit", "-q", "-m", "evidence")
        self.git(work, "push", "-q", str(base / "origin"), "ci-evidence/42")
        self.git(work, "push", "-q", str(base / "origin"), "ci-evidence/42:ci-evidence/mutants-42")

    def git(self, cwd, *args):
        return subprocess.run(["git", *args], cwd=cwd, env=self.env, check=True, capture_output=True, text=True)

    def fake_gh(self, status="completed", conclusion="success", workflow="verify", head=None, event="workflow_dispatch", attempt=1,
                path=".github/workflows/verify.yml", jobs=None, jobs_reply=None, repo=REPO_NAME, head_repo=None, pull_requests=None,
                ann=None, anns=None, ann_reply=None, jobs_page2=None):
        """A gh that answers GitHub's API in its real shapes (WP-194; the manager's reading of runs
        46263918236 and 46281857012): `actions/runs/<id>` the run (path, event, head_sha,
        run_attempt, repository and head_repository full_name, pull_requests[].base.sha), its jobs
        with filter=latest page by page (jobs on page 1, jobs_page2 on page 2, none after), and
        `check-runs/<job id>/annotations` page by page: the publishing job (merge, or mutants) carries
        one ci-evidence-manifest notice whose value is the manifest of the branch's directories of
        run 42 as they are now (ann overrides it, anns replaces the list). jobs_reply/ann_reply:
        "fail" exits 1, any other string is printed as is."""
        head = head or self.head
        if pull_requests is None:
            pull_requests = [{"base": {"sha": head}, "head": {"sha": "f" * 40}}] if event == "pull_request" else []
        run = {"status": status, "conclusion": conclusion, "head_sha": head, "event": event, "name": workflow, "run_attempt": attempt, "path": path,
               "repository": {"full_name": repo}, "head_repository": {"full_name": head_repo or repo}, "pull_requests": pull_requests}
        if jobs is None:
            jobs = [{"id": 1, "name": "a", "run_attempt": attempt}, {"id": 2, "name": "merge" if workflow != "mutants" else "mutants", "run_attempt": attempt}]
        for f in self.bin.glob("*.json*"):
            f.unlink()
        (self.bin / "run.json").write_text(json.dumps(run))
        total = len(jobs) + len(jobs_page2 or [])
        (self.bin / "jobs-1.json").write_text(json.dumps({"total_count": total, "jobs": jobs}) if jobs_reply in (None, "fail") else jobs_reply)
        if jobs_reply == "fail":
            (self.bin / "jobs-1.json.fail").write_text("")
        if jobs_page2 is not None:
            (self.bin / "jobs-2.json").write_text(json.dumps({"total_count": total, "jobs": jobs_page2}))
        if anns is None:
            anns = [{"annotation_level": "warning", "title": "Node.js", "message": "Node.js 20 actions are deprecated"},
                    {"annotation_level": "notice", "title": "ci-evidence-manifest", "message": ann or self.branch_manifest()}]
        for j in jobs + (jobs_page2 or []):
            if j.get("name") in ("merge", "mutants"):
                (self.bin / f"ann-{j['id']}-1.json").write_text(json.dumps(anns) if ann_reply in (None, "fail") else ann_reply)
                if ann_reply == "fail":
                    (self.bin / f"ann-{j['id']}-1.json.fail").write_text("")
        (self.bin / "calls.log").write_text("")
        gh = self.bin / "gh"
        gh.write_text(FAKE_GH)
        gh.chmod(gh.stat().st_mode | stat.S_IEXEC)

    def branch_manifest(self, run_id="42"):
        """The manifest digest of the work branch's directories naming run `run_id` (an
        implementation of its own, so a change of project.py's is seen)."""
        ev = self.base / "work" / "evidence"
        dirs = [d for d in ev.iterdir() if d.is_dir() and (d / "run.json").exists()
                and str((json.loads((d / "run.json").read_text()).get("ci") or {}).get("run_id")) == run_id]
        return manifest_of(dirs)

    def assert_refused(self, r, text, code=None):
        self.assertEqual(r.returncode, project.E_VALIDATION if code is None else code, r.stdout + r.stderr)
        self.assertIn(text, r.stdout)
        self.assertFalse(self.imported())
        self.assertEqual(list((self.base / "tmp").iterdir()), [], "a temporary copy was left behind")

    def commit_root(self, msg):
        self.git(self.root, "add", "-A"); self.git(self.root, "commit", "-q", "-m", msg)
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.root, env=self.env, capture_output=True, text=True, check=True).stdout.strip()

    # WP-194, A1 (the owner's control 1): the literal path of the run's workflow file decides, and
    # that file must be in HEAD with the bytes it had at the run's head; never the display name.
    def test_a_run_of_another_workflow_file_named_verify_is_refused(self):
        self.fake_gh(workflow="verify", path=".github/workflows/other.yml")
        self.assert_refused(self.run_import(), "import refused: run 42 ran '.github/workflows/other.yml', not '.github/workflows/verify.yml'")

    def test_a_path_differing_in_case_prefix_or_a_trailing_space_is_refused(self):
        for path in (".github/workflows/Verify.yml", "./.github/workflows/verify.yml", ".github/workflows/verify.yml ", ".github/workflows/verify.yml@refs/heads/x"):
            with self.subTest(path=path):
                self.fake_gh(path=path)
                self.assert_refused(self.run_import(), f"import refused: run 42 ran {path!r}, not '.github/workflows/verify.yml'")

    def test_the_display_name_decides_nothing_the_path_does(self):
        self.fake_gh(workflow="anything", path=".github/workflows/verify.yml")
        r = self.run_import()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(self.imported())

    def test_a_mutants_import_needs_the_mutants_workflow_file(self):
        self.fake_gh(workflow="mutants", path=".github/workflows/verify.yml")
        self.assert_refused(self.run_import("mutants-42"), "import refused: run mutants-42 ran '.github/workflows/verify.yml', not '.github/workflows/mutants.yml'")

    def test_a_mutants_run_of_the_mutants_workflow_file_is_imported(self):
        self.fake_gh(workflow="mutants", path=".github/workflows/mutants.yml")
        r = self.run_import("mutants-42")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("imported 1 run(s) from CI run mutants-42", r.stdout)

    def test_the_workflow_file_absent_at_HEAD_is_refused(self):
        (self.root / ".github" / "workflows" / "verify.yml").unlink()
        self.commit_root("drop verify.yml")
        self.fake_gh()  # the run's head (the base commit) still held it
        self.assert_refused(self.run_import(), "import refused: .github/workflows/verify.yml is not in the tree at HEAD")

    def test_the_workflow_file_differing_by_one_byte_at_the_runs_head_is_refused(self):
        (self.root / ".github" / "workflows" / "verify.yml").write_text("name: verifz\n")
        self.commit_root("edit verify.yml by one byte")
        self.fake_gh()  # the run ran on the base commit's file
        self.assert_refused(self.run_import(), "import refused: .github/workflows/verify.yml at the run's head " + self.head[:8] + " differs from HEAD's")

    def test_a_run_of_the_edited_workflow_file_is_imported_once_HEAD_holds_the_same_bytes(self):
        (self.root / ".github" / "workflows" / "verify.yml").write_text("name: verifz\n")
        self.head = self.commit_root("edit verify.yml by one byte")
        self.fake_gh()  # the honest change: a run of the commit that holds the new file
        r = self.run_import()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(self.imported())

    def test_a_conclusion_other_than_success_or_a_run_in_progress_is_refused(self):
        for status, conclusion in (("completed", "failure"), ("completed", "cancelled"), ("completed", None), ("in_progress", None)):
            with self.subTest(status=status, conclusion=conclusion):
                self.fake_gh(status=status, conclusion=conclusion)
                self.assert_refused(self.run_import(), f"import refused: run 42 is {status}/{conclusion}, not completed/success")

    # WP-194, A2: every job of the run is of the run's one attempt (no partial re-run mixed in).
    def test_a_job_of_an_earlier_attempt_is_refused_naming_the_job_and_both_attempts(self):
        jobs = [{"id": 1, "name": "a", "run_attempt": 2}, {"id": 2, "name": "shard-3", "run_attempt": 1}, {"id": 3, "name": "merge", "run_attempt": 2}]
        self.set_run_attempt(2)  # the directory names attempt 2: A2's rule alone can refuse it (the audit)
        self.fake_gh(attempt=2, jobs=jobs)
        self.assert_refused(self.run_import(), "import refused: job 'shard-3' (id 2) is of attempt 1, the run is at attempt 2")

    def set_run_attempt(self, attempt):
        work = self.base / "work"
        run = json.loads((self.run_dir / "run.json").read_text()); run["ci"]["run_attempt"] = attempt
        self.run_json = json.dumps(run); (self.run_dir / "run.json").write_text(self.run_json)
        self.git(work, "add", "-A"); self.git(work, "commit", "-q", "-m", f"attempt {attempt}")
        self.git(work, "push", "-q", "-f", str(self.base / "origin"), "ci-evidence/42")

    def forge_branch(self):
        """The red team's scenario (red194_import.py): ci-evidence/42 pushed by hand after the run,
        its verdict forged; GitHub's run record still says success."""
        work = self.base / "work"
        (self.run_dir / "verdict.json").write_text(json.dumps({"test_id": "TST-X", "verdict": "PASS", "forged": True}))
        self.git(work, "add", "-A"); self.git(work, "commit", "-q", "-m", "forged")
        self.git(work, "push", "-q", "-f", str(self.base / "origin"), "ci-evidence/42")

    # WP-194 round 2 (R2): what the branch holds is bound to the run by its publishing job's one
    # ci-evidence-manifest annotation.
    def test_a_forged_branch_is_refused_by_the_runs_manifest(self):
        genuine = self.branch_manifest()
        self.forge_branch()
        forged = self.branch_manifest()
        self.assertNotEqual(genuine, forged)
        jobs = [{"id": 1, "name": "a", "run_attempt": 1, "conclusion": "failure"}, {"id": 2, "name": "merge", "run_attempt": 1, "conclusion": "failure"}]
        self.fake_gh(jobs=jobs, ann=genuine)
        self.assert_refused(self.run_import(), f"import refused: the branch's directories of run 42 have manifest {forged}, the run's job 'merge' (id 2) annotated {genuine}")

    def test_a_branch_directory_holding_a_symbolic_link_is_refused_at_import(self):
        # WP-194 round 3 (G9): a symbolic link inside a run directory is refused when the manifest is
        # computed (fail closed), whatever it points at.
        genuine = self.branch_manifest()
        work = self.base / "work"
        (self.run_dir / "linked.log").symlink_to("stdout.log")
        self.git(work, "add", "-A"); self.git(work, "commit", "-q", "-m", "a link")
        self.git(work, "push", "-q", "-f", str(self.base / "origin"), "ci-evidence/42")
        self.fake_gh(ann=genuine)
        self.assert_refused(self.run_import(), f"import refused: the manifest cannot be computed: {self.run_dir.name}/linked.log is a symbolic link (a run directory holds files and directories alone); nothing imported")

    def test_the_manifest_annotation_must_be_one_and_64_hex(self):
        good = {"annotation_level": "notice", "title": "ci-evidence-manifest", "message": None}
        for label, anns, text in (("none", [], "import refused: job 'merge' (id 2) of run 42 carries no ci-evidence-manifest annotation"),
                                  ("two", [dict(good, message="a" * 64), dict(good, message="a" * 64)], "import refused: job 'merge' (id 2) of run 42 carries 2 ci-evidence-manifest annotations"),
                                  ("not hex", [dict(good, message="z" * 64)], "import refused: the ci-evidence-manifest annotation of job 'merge' (id 2) is " + repr("z" * 64) + ", not 64 lowercase hex"),
                                  ("short", [dict(good, message="a" * 63)], "import refused: the ci-evidence-manifest annotation of job 'merge' (id 2) is " + repr("a" * 63) + ", not 64 lowercase hex")):
            with self.subTest(label):
                self.fake_gh(anns=anns)
                self.assert_refused(self.run_import(), text)

    def test_the_annotations_are_read_page_by_page_and_a_failing_call_blocks(self):
        self.fake_gh()
        (self.bin / "ann-2-2.json").write_text(json.dumps([{"annotation_level": "notice", "title": "ci-evidence-manifest", "message": "b" * 64}]))
        (self.bin / "ann-2-1.json").write_text(json.dumps([{"annotation_level": "warning", "title": "w", "message": "m"}] * 99
                                                          + [{"annotation_level": "notice", "title": "ci-evidence-manifest", "message": self.branch_manifest()}]))
        self.assert_refused(self.run_import(), "import refused: job 'merge' (id 2) of run 42 carries 2 ci-evidence-manifest annotations")
        self.fake_gh(ann_reply="fail")
        self.assert_refused(self.run_import(), "import blocked: gh api repos/{owner}/{repo}/check-runs/2/annotations?per_page=100&page=1 failed", project.E_BLOCKED)
        self.fake_gh(ann_reply="not json")
        self.assert_refused(self.run_import(), "import blocked: gh api repos/{owner}/{repo}/check-runs/2/annotations?per_page=100&page=1 returned no JSON", project.E_BLOCKED)

    def test_a_run_without_its_publishing_job_is_refused(self):
        self.fake_gh(jobs=[{"id": 1, "name": "a", "run_attempt": 1}])
        self.assert_refused(self.run_import(), "import refused: run 42 lists no job named 'merge' (the job that publishes and annotates its evidence)")

    def test_the_honest_run_imports_with_its_manifest_and_the_calls_are_the_apis(self):
        self.fake_gh()
        r = self.run_import()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("api repos/{owner}/{repo}/check-runs/2/annotations?per_page=100&page=1", (self.bin / "calls.log").read_text().splitlines())

    # R3: the run is of this repository (WP-196: a pull_request run is refused whatever its base).
    def test_a_run_of_another_repository_is_refused(self):
        for field, value, text in (("repo", None, "import refused: run 42 is of repository None, not 'ccq9/nawah-os'"),  # round 3, G4 d
                                   ("repo", "evil/fork", "import refused: run 42 is of repository 'evil/fork', not 'ccq9/nawah-os'"),
                                   ("head_repo", "evil/fork", "import refused: run 42 ran the head of repository 'evil/fork', not 'ccq9/nawah-os'")):
            with self.subTest(field, value=value):
                self.fake_gh(**{field: value})
                self.assert_refused(self.run_import(), text)

    def test_this_repositorys_name_comes_from_GH_REPO_or_the_origin_url(self):
        del self.env["GH_REPO"]
        self.fake_gh()
        self.assert_refused(self.run_import(), "import blocked: this repository's name is not readable (GH_REPO unset and origin is not a github.com URL)", project.E_BLOCKED)
        for url in ("https://github.com/ccq9/nawah-os.git", "git@github.com:ccq9/nawah-os.git", "https://github.com/ccq9/nawah-os"):
            with self.subTest(url=url):
                self.git(self.root, "config", "remote.origin.pushurl", "x")  # fetch stays on the local origin
                self.assertEqual(project.repo_from_url(url), "ccq9/nawah-os")
        for url in ("https://example.com/ccq9/nawah-os.git", str(self.base / "origin"), "https://github.com/ccq9"):
            with self.subTest(url=url):
                self.assertIsNone(project.repo_from_url(url))

    def test_a_run_of_another_event_than_push_or_dispatch_is_refused(self):
        """WP-196 (D1; the red team's rt2): what GitHub's API returns about a run's pull request is
        its present state, so a pull_request run is refused whatever its base; push and
        workflow_dispatch runs alone are taken, before the branch is fetched."""
        side = self.commit_side()
        for name, kw, event in (("pull_request, its base an ancestor of its head", {"pull_requests": [{"base": {"sha": self.head}}]}, "pull_request"),
                                ("pull_request, a foreign base (rt2)", {"pull_requests": [{"base": {"sha": side}}]}, "pull_request"),
                                ("schedule", {}, "schedule")):
            with self.subTest(name):
                shutil.rmtree(self.root / "evidence" / self.run_dir.name, True)
                self.fake_gh(event=event, **kw)
                self.assert_refused(self.run_import(), f"import refused: run 42 is a {event} run: push and workflow_dispatch runs alone are taken (their workflow file is the one at the run's head); nothing imported")
                self.assertFalse(any("ci-evidence" in l or "fetch" in l for l in (self.bin / "calls.log").read_text().splitlines()))
                self.assertNotIn("ci/42", self.git(self.root, "branch", "-r").stdout)
        for event in ("workflow_dispatch", "push"):
            with self.subTest(control=event):
                shutil.rmtree(self.root / "evidence" / self.run_dir.name, True)
                self.fake_gh(event=event)
                r = self.run_import()
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertTrue(self.imported())

    def test_the_manifest_refuses_a_path_holding_a_control_character(self):
        """WP-196 (D3; the red team's rt4): a file name holding a newline can make two directories'
        lines one: x.log and y.log deleted, a directory named `x.log <sha of x>\\n<dir>` holding y.log
        gives the same manifest. evidence_manifest refuses such a path, the import then."""
        base = self.base / "m"; d = base / "20260101T000000Z-deadbeef-002"; d.mkdir(parents=True)
        (d / "x.log").write_bytes(b"x"); (d / "y.log").write_bytes(b"y")
        honest = manifest_of([d])
        (d / "x.log").unlink(); (d / "y.log").unlink()
        forged = f"x.log {sha(b'x')}\n{d.name}"
        (d / forged).mkdir(); (d / forged / "y.log").write_bytes(b"y")
        self.assertEqual(manifest_of([d]), honest)  # the forgery: one line where there were two
        with self.assertRaises(ValueError) as cm:
            project.evidence_manifest([d])
        self.assertEqual(str(cm.exception), f"{d.name}/{forged!r} holds a character below 0x20 (a run directory's paths are printable)")
        work = self.base / "work"
        (self.run_dir / "a\nb.log").write_text("z")
        self.git(work, "add", "-A"); self.git(work, "commit", "-q", "-m", "control character")
        self.git(work, "push", "-q", "-f", str(self.base / "origin"), "ci-evidence/42")
        self.fake_gh()
        self.assert_refused(self.run_import(), f"import refused: the manifest cannot be computed: {self.run_dir.name}/'a\\nb.log' holds a character below 0x20 (a run directory's paths are printable); nothing imported")

    def commit_side(self):
        """A commit beside HEAD (not its ancestor) the clone holds."""
        self.git(self.root, "checkout", "-q", "-b", "side")
        (self.root / "side.txt").write_text("s"); side = self.commit_root("side")
        self.git(self.root, "checkout", "-q", "-")
        return side

    def test_the_jobs_second_page_is_read(self):
        page1 = [{"id": 100 + i, "name": f"shard-{i}", "run_attempt": 2} for i in range(99)] + [{"id": 2, "name": "merge", "run_attempt": 2}]
        self.set_run_attempt(2)
        self.fake_gh(attempt=2, jobs=page1, jobs_page2=[{"id": 7, "name": "late", "run_attempt": 1}])
        self.assert_refused(self.run_import(), "import refused: job 'late' (id 7) is of attempt 1, the run is at attempt 2")
        self.fake_gh(attempt=2, jobs=page1, jobs_page2=[{"id": 7, "name": "late", "run_attempt": 2}])
        r = self.run_import()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("api repos/{owner}/{repo}/actions/runs/42/jobs?filter=latest&per_page=100&page=2", (self.bin / "calls.log").read_text().splitlines())

    # R4: the attempt is an integer of at least 1, and each job names one equal to it.
    def test_an_attempt_that_is_no_positive_integer_is_refused(self):
        for attempt in ("1", 0):
            with self.subTest(attempt=attempt):
                self.set_run_attempt(attempt)
                self.fake_gh(attempt=attempt)
                self.assert_refused(self.run_import(), f"import refused: run 42 names no attempt ({attempt!r})")

    def test_a_job_naming_no_attempt_is_refused(self):
        self.fake_gh(jobs=[{"id": 1, "name": "a"}, {"id": 2, "name": "merge", "run_attempt": 1}])
        self.assert_refused(self.run_import(), "import refused: job 'a' (id 1) is of attempt None, the run is at attempt 1")

    def test_the_jobs_are_read_with_filter_latest_page_by_page(self):
        self.fake_gh()
        r = self.run_import()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        calls = (self.bin / "calls.log").read_text().splitlines()
        self.assertIn("api repos/{owner}/{repo}/actions/runs/42", calls)
        self.assertIn("api repos/{owner}/{repo}/actions/runs/42/jobs?filter=latest&per_page=100&page=1", calls)

    def test_a_failing_jobs_call_or_one_without_json_blocks_the_import(self):
        for reply, text in (("fail", "import blocked: gh api repos/{owner}/{repo}/actions/runs/42/jobs?filter=latest&per_page=100&page=1 failed"),
                            ("not json", "import blocked: gh api repos/{owner}/{repo}/actions/runs/42/jobs?filter=latest&per_page=100&page=1 returned no JSON"),
                            ('{"total_count": 1}', "import blocked: gh api repos/{owner}/{repo}/actions/runs/42/jobs?filter=latest&per_page=100&page=1 returned no jobs list")):
            with self.subTest(reply=reply):
                self.fake_gh(jobs_reply=reply)
                self.assert_refused(self.run_import(), text, project.E_BLOCKED)

    def test_a_run_listing_no_job_is_refused(self):
        self.fake_gh(jobs=[])
        self.assert_refused(self.run_import(), "import refused: GitHub lists no job of run 42")

    def run_import(self, run="42"):
        return subprocess.run([sys.executable, "-I", str(REPO / "tools" / "project.py"), "import-ci-evidence", "--run", run],
                              env={**self.env, "NAWAH_ROOT": str(self.root)}, capture_output=True, text=True)

    def imported(self):
        return (self.root / "evidence" / self.run_dir.name).exists()

    def test_a_successful_verify_run_is_imported_with_import_json_and_an_untouched_run_json(self):
        self.fake_gh()
        r = self.run_import()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(self.imported())
        d = self.root / "evidence" / self.run_dir.name
        self.assertEqual(d.joinpath("run.json").read_text(), self.run_json)
        imp = json.loads(d.joinpath("import.json").read_text())
        self.assertEqual(imp["ci_run_id"], "42")
        self.assertEqual(imp["conclusion"], "success")
        self.assertEqual(imp["head_sha"], self.head)
        for k in ("event", "run_attempt", "evidence_branch_commit", "imported_at"):
            self.assertIn(k, imp)
        # the importer's identity (REQ-M0-006: who adopted the evidence), never a free string
        self.assertIn(imp["importer"]["worker"], ("verification-runner", "interactive-agent", "test"))
        self.assertTrue(imp["importer"]["identity"])

    def test_a_cancelled_or_failed_run_imports_nothing(self):
        for conclusion in ("cancelled", "failure"):
            self.fake_gh(conclusion=conclusion)
            r = self.run_import()
            self.assertNotEqual(r.returncode, 0, conclusion)
            self.assertFalse(self.imported(), conclusion)

    def test_another_workflow_imports_nothing(self):
        self.fake_gh(workflow="release", path=".github/workflows/release.yml")
        self.assertNotEqual(self.run_import().returncode, 0)
        self.assertFalse(self.imported())

    def test_a_head_that_is_not_an_ancestor_of_HEAD_imports_nothing(self):
        self.fake_gh(head="0123456789abcdef0123456789abcdef01234567")
        r = self.run_import()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("import refused: the run's head '01234567' is not an ancestor of HEAD", r.stdout)  # its own refusal (WP-194 round 2)
        self.assertFalse(self.imported())

    def test_a_malformed_run_id_imports_nothing(self):
        self.fake_gh()
        self.assertNotEqual(self.run_import("42;rm").returncode, 0)
        self.assertFalse(self.imported())

    def test_without_gh_the_import_is_blocked(self):
        """PATH holds git alone (the audit of 77d48c91: the system's gh stayed on PATH and the test
        passed through the 'gh run view failed' branch, not the one it names)."""
        only_git = self.base / "only-git"; only_git.mkdir()
        os.symlink(shutil.which("git", path=os.environ.get("PATH", "/usr/bin:/bin")), only_git / "git")
        self.env["PATH"] = str(only_git)
        r = self.run_import()
        self.assertEqual(r.returncode, project.E_BLOCKED, r.stdout + r.stderr)
        self.assertIn("gh is not on PATH", r.stdout)
        self.assertFalse(self.imported())

    def add_foreign_dir(self, run_id="41", attempt=1, test_id="TST-Y"):
        """The evidence branch also holds a run directory of another run or attempt (WP-81: three
        jobs' evidence merged; a stray directory would receive this run's receipt and fail the
        validator only later), or of this run (run_id="42") for another test or the same one."""
        work = self.base / "work"
        foreign = work / "evidence" / "20260101T000000Z-deadbeef-001-b"
        foreign.mkdir(parents=True)
        (foreign / "verdict.json").write_text(json.dumps({"test_id": test_id, "verdict": "PASS"}))
        (foreign / "run.json").write_text(json.dumps({"run_id": foreign.name, "worker": "verification-runner",
                                                      "ci": {"run_id": run_id, "run_attempt": attempt, "workflow": "verify", "event": "pull_request",
                                                             "sha": "cafe", "head_sha": self.head, "ref": "x"}}))
        self.git(work, "add", "-A"); self.git(work, "commit", "-q", "-m", "foreign")
        self.git(work, "push", "-q", "-f", str(self.base / "origin"), "ci-evidence/42")
        return foreign.name

    def assert_refused_whole(self, r, name):
        self.assertEqual(r.returncode, project.E_VALIDATION, r.stdout + r.stderr)
        self.assertIn(name, r.stdout)
        self.assertEqual(sorted(p.name for p in (self.root / "evidence").iterdir()), [])
        self.assertEqual(list((self.base / "tmp").iterdir()), [], "a temporary copy was left behind")

    def test_a_run_dir_of_another_run_is_refused_and_nothing_is_imported(self):
        name = self.add_foreign_dir(run_id="41")
        self.fake_gh()
        self.assert_refused_whole(self.run_import(), name)

    def test_a_run_dir_of_another_attempt_is_refused_and_nothing_is_imported(self):
        name = self.add_foreign_dir(attempt=2)
        self.fake_gh()
        self.assert_refused_whole(self.run_import(), name)

    def test_a_run_dir_without_ci_identity_is_refused_and_nothing_is_imported(self):
        work = self.base / "work"
        bare = work / "evidence" / "20260101T000000Z-deadbeef-001-c"
        bare.mkdir(parents=True)
        (bare / "verdict.json").write_text(json.dumps({"test_id": "TST-Z", "verdict": "PASS"}))
        (bare / "run.json").write_text(json.dumps({"run_id": bare.name, "worker": "verification-runner"}))
        self.git(work, "add", "-A"); self.git(work, "commit", "-q", "-m", "no ci")
        self.git(work, "push", "-q", "-f", str(self.base / "origin"), "ci-evidence/42")
        self.fake_gh()
        self.assert_refused_whole(self.run_import(), bare.name)

    def add_committed_dirs(self):
        """The real evidence branch holds the whole committed evidence tree (verify.yml, mutants.yml:
        `git add -f evidence/` on the full checkout): older directories, 1.0.0 without a ci object or
        naming other runs, that HEAD already carries under evidence/. They are skipped, never checked
        against this run's identity (the audit of WP-81, C1: refs/remotes/ci/42775276374 holds 7367
        such directories)."""
        work = self.base / "work"
        names = []
        for name, ci in (("20251017T210133Z-c049336e-001", None), ("20251018T000000Z-c049336e-001", {"run_id": "41", "run_attempt": 1, "sha": "beef"})):
            run = {"run_id": name, "worker": "test"}
            if ci:
                run["ci"] = ci
            for parent in (work / "evidence", self.root / "evidence"):
                d = parent / name
                d.mkdir(parents=True)
                (d / "verdict.json").write_text(json.dumps({"test_id": "TST-OLD", "verdict": "PASS"}))
                (d / "run.json").write_text(json.dumps(run))
            names.append(name)
        self.git(work, "add", "-A"); self.git(work, "commit", "-q", "-m", "committed tree")
        self.git(work, "push", "-q", "-f", str(self.base / "origin"), "ci-evidence/42")
        self.git(self.root, "add", "-A"); self.git(self.root, "commit", "-q", "-m", "committed evidence")
        self.head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.root, env=self.env, capture_output=True, text=True, check=True).stdout.strip()
        return names

    def test_committed_dirs_without_this_runs_identity_are_skipped_and_this_runs_imported(self):
        old = self.add_committed_dirs()
        before = {n: (self.root / "evidence" / n / "run.json").read_text() for n in old}
        self.fake_gh()
        r = self.run_import()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("imported 1 run(s) from CI run 42", r.stdout)
        self.assertTrue((self.root / "evidence" / self.run_dir.name / "import.json").exists())
        for n in old:
            self.assertFalse((self.root / "evidence" / n / "import.json").exists(), n)
            self.assertEqual((self.root / "evidence" / n / "run.json").read_text(), before[n], n)
        self.assertEqual(list((self.base / "tmp").iterdir()), [], "a temporary copy was left behind")

    def test_only_the_new_run_directories_are_checked_out_of_the_branch(self):
        """WP-151 (L-016): the branch holds the whole committed tree (13.7 GB on 2026-11-17), so
        the import stages the directories it adopts alone. On the branch side every file of the
        directories already under evidence/ goes through a required smudge filter that fails:
        any checkout of them fails inside git, whatever form the importer gives its pathspecs."""
        old = self.add_committed_dirs()
        (self.root / ".git" / "info").mkdir(exist_ok=True)
        (self.root / ".git" / "info" / "attributes").write_text("".join(f"/evidence/{n}/** filter=refuse\n" for n in old))
        for key, value in (("smudge", "false"), ("clean", "cat"), ("required", "true")):
            self.git(self.root, "config", f"filter.refuse.{key}", value)
        self.fake_gh()
        r = self.run_import()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"skipped {len(old)} run(s) already under evidence/", r.stdout)
        self.assertIn("imported 1 run(s) from CI run 42", r.stdout)
        self.assertTrue((self.root / "evidence" / self.run_dir.name / "import.json").exists())
        self.assertEqual(list((self.base / "tmp").iterdir()), [], "a temporary copy was left behind")
        # the trap is armed: a checkout of a skipped directory from the fetched branch fails
        probe = self.base / "probe"; probe.mkdir()
        p = subprocess.run(["git", f"--work-tree={probe}", "checkout", "-q", "ci/42", "--", f"evidence/{old[0]}"], cwd=self.root,
                           env={**self.env, "GIT_INDEX_FILE": str(probe / ".index")}, capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("refuse", p.stderr)

    def test_a_new_foreign_dir_next_to_committed_ones_is_refused_and_nothing_is_written(self):
        old = self.add_committed_dirs()
        name = self.add_foreign_dir(run_id="41")
        self.fake_gh()
        r = self.run_import()
        self.assertEqual(r.returncode, project.E_VALIDATION, r.stdout + r.stderr)
        self.assertIn(name, r.stdout)
        self.assertEqual(sorted(p.name for p in (self.root / "evidence").iterdir()), sorted(old))
        for n in old:
            self.assertFalse((self.root / "evidence" / n / "import.json").exists(), n)
        self.assertEqual(list((self.base / "tmp").iterdir()), [], "a temporary copy was left behind")

    def test_two_new_run_dirs_of_one_test_id_are_refused_and_nothing_is_imported(self):
        """WP-98 (the audit of WP-96): attach_evidence replaces a test's reference, so of two new
        run directories of one test the last attached would win, and a PASS could cover a FAIL of
        the same test. Two NEW directories naming one test id import nothing (the directories
        already under evidence/ are skipped, never compared); two tests import both."""
        name = self.add_foreign_dir(run_id="42", test_id="TST-X")
        self.fake_gh()
        r = self.run_import()
        self.assert_refused_whole(r, name)
        self.assertIn(self.run_dir.name, r.stdout)
        self.assertIn("TST-X", r.stdout)

    def test_two_new_run_dirs_of_two_test_ids_are_both_imported(self):
        self.add_committed_dirs()  # two committed directories of one test id, skipped: no clash
        self.add_foreign_dir(run_id="42", test_id="TST-Y")
        self.fake_gh()
        r = self.run_import()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("imported 2 run(s) from CI run 42", r.stdout)

    # WP-194 correction 6 (the first real cycle on 8e3039d817: verify 46352711673 and mutants
    # 46352697478, their directories interleaved): the import cites a test's run only when it is
    # that test's newest run under evidence/ by the run directory's name, the gate's own order.
    V1, V2 = "20261130T042511Z-8e3039d8-001-a", "20261130T044000Z-8e3039d8-002-a"  # verify run 42
    M1, M2 = "20261130T042335Z-8e3039d8-001", "20261130T064300Z-8e3039d8-002"  # mutants run 43

    def push_run(self, branch, dirs):
        """Branch ci-evidence/<branch> holding `dirs` ((name, test id, verdict)) of CI run <branch's
        digits>, pushed over any earlier one; returns their manifest."""
        work = self.base / f"work-{branch}"
        if work.exists():
            shutil.rmtree(work)
        self.git(self.base, "init", "-q", work.name)
        ci_run = branch.split("-")[-1]
        for name, tid, verdict in dirs:
            d = work / "evidence" / name; d.mkdir(parents=True)
            (d / "verdict.json").write_text(json.dumps({"test_id": tid, "verdict": verdict}))
            (d / "run.json").write_text(json.dumps({"run_id": name, "worker": "verification-runner",
                                                    "ci": {"run_id": ci_run, "run_attempt": 1, "workflow": "x", "event": "push", "sha": "cafe", "head_sha": self.head, "ref": "x"}}))
        self.git(work, "checkout", "-q", "-b", f"ci-evidence/{branch}")
        self.git(work, "add", "-A"); self.git(work, "commit", "-q", "-m", "evidence")
        self.git(work, "push", "-q", "-f", str(self.base / "origin"), f"ci-evidence/{branch}")
        return manifest_of([work / "evidence" / n for n, _, _ in dirs])

    def fresh_records(self, refs=None, extra=None):
        """A fresh root: evidence/ holding `extra` ((name, test id, verdict)) alone; docs/ with T1 and
        T2 (T1 citing `refs`), WP-1 and stage M1 citing `refs`."""
        for d in (self.root / "evidence").iterdir():
            shutil.rmtree(d)
        for name, tid, verdict in extra or []:
            d = self.root / "evidence" / name; d.mkdir()
            (d / "verdict.json").write_text(json.dumps({"test_id": tid, "verdict": verdict}))
        docs = self.root / "docs"; docs.mkdir(exist_ok=True)
        refs = list(refs or [])
        (docs / "tests.json").write_text(json.dumps({"records": [{"id": "T1", "verdict": "PASS" if refs else "NOT_RUN", "evidence_refs": refs},
                                                                 {"id": "T2", "verdict": "NOT_RUN", "evidence_refs": []}]}))
        (docs / "work-items.json").write_text(json.dumps({"records": [{"id": "WP-1", "evidence_refs": refs}]}))
        (docs / "stages.json").write_text(json.dumps({"records": [{"id": "M1", "gate_evidence_refs": refs}]}))

    def import_ok(self, branch, ann):
        mutants = branch.startswith("mutants-")
        self.fake_gh(workflow="mutants" if mutants else "verify", path=f".github/workflows/{'mutants' if mutants else 'verify'}.yml", ann=ann)
        r = self.run_import(branch)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout.splitlines()

    def cited(self, name="tests"):
        return {r["id"]: (r.get("verdict"), r.get("evidence_refs", r.get("gate_evidence_refs")))
                for r in json.loads((self.root / "docs" / f"{name}.json").read_text())["records"]}

    def test_two_interleaved_runs_of_one_commit_leave_each_test_on_its_newest_run_in_either_order(self):
        """(a) the real cycle's shape: T1 newer in V, T2 newer in M; V-then-M and M-then-V end alike,
        and the older directory's line says it is not cited."""
        v = self.push_run("42", [(self.V1, "T1", "PASS"), (self.V2, "T2", "FAIL")])
        m = self.push_run("mutants-43", [(self.M1, "T1", "FAIL"), (self.M2, "T2", "PASS")])
        for order in (("42", "mutants-43"), ("mutants-43", "42")):
            with self.subTest(order=order):
                self.fresh_records()
                out = [line for b in order for line in self.import_ok(b, v if b == "42" else m)]
                self.assertEqual(self.cited()["T1"], ("PASS", [f"evidence/{self.V1}"]), out)
                self.assertEqual(self.cited()["T2"], ("PASS", [f"evidence/{self.M2}"]), out)
                for name in (self.V1, self.V2, self.M1, self.M2):
                    self.assertTrue((self.root / "evidence" / name / "import.json").is_file(), name)
                if order[0] == "42":
                    self.assertIn(f"imported {self.M1} T1 FAIL (not cited: evidence/{self.V1} is newer)", out)
                    self.assertIn(f"imported {self.M2} T2 PASS", out)
                else:
                    self.assertIn(f"imported {self.V2} T2 FAIL (not cited: evidence/{self.M2} is newer)", out)
                    self.assertIn(f"imported {self.V1} T1 PASS", out)
                self.assertIn("imported 2 run(s) from CI run " + order[1], out)

    def test_an_older_pass_imported_after_a_newer_fail_leaves_the_fail_cited(self):
        """(b) SECURITY: an older PASS of T1, imported second, never covers the newer FAIL."""
        self.fresh_records()
        self.import_ok("42", self.push_run("42", [(self.V1, "T1", "FAIL")]))
        out = self.import_ok("mutants-43", self.push_run("mutants-43", [(self.M1, "T1", "PASS")]))
        self.assertEqual(self.cited()["T1"], ("FAIL", [f"evidence/{self.V1}"]), out)
        self.assertIn(f"imported {self.M1} T1 PASS (not cited: evidence/{self.V1} is newer)", out)

    def test_an_older_fail_imported_after_a_newer_pass_leaves_the_pass_cited_and_names_the_fail(self):
        """(b) the mirror: the order decides, not the verdict."""
        self.fresh_records()
        self.import_ok("42", self.push_run("42", [(self.V1, "T1", "PASS")]))
        out = self.import_ok("mutants-43", self.push_run("mutants-43", [(self.M1, "T1", "FAIL")]))
        self.assertEqual(self.cited()["T1"], ("PASS", [f"evidence/{self.V1}"]), out)
        self.assertIn(f"imported {self.M1} T1 FAIL (not cited: evidence/{self.V1} is newer)", out)

    def test_another_record_follows_the_test_to_its_newest_run_and_not_to_an_older_one(self):
        """(c) WP-1 and stage M1 cite T1's run P; V's newer T1 moves them (the control), M's T1,
        newer than P and older than V's, does not."""
        p = "20261130T040000Z-8e3039d8-001-z"
        self.fresh_records(refs=[f"evidence/{p}"], extra=[(p, "T1", "PASS")])
        self.import_ok("42", self.push_run("42", [(self.V1, "T1", "PASS")]))
        for name in ("work-items", "stages"):
            self.assertEqual(self.cited(name)[{"work-items": "WP-1", "stages": "M1"}[name]][1], [f"evidence/{self.V1}"], name)
        self.import_ok("mutants-43", self.push_run("mutants-43", [(self.M1, "T1", "PASS")]))
        for name in ("work-items", "stages"):
            self.assertEqual(self.cited(name)[{"work-items": "WP-1", "stages": "M1"}[name]][1], [f"evidence/{self.V1}"], name)
        self.assertEqual(self.cited()["T1"], ("PASS", [f"evidence/{self.V1}"]))

    def evidence_state(self):
        return (self.root / "docs" / "tests.json").read_bytes(), sorted(p.name for p in (self.root / "evidence").iterdir())

    def test_a_newer_uncited_run_under_evidence_refuses_the_import(self):
        """Round 2 (the red team's R2): a run of T1 under evidence/, newer than the imported one and
        cited by no record, would leave T1 on its old run through every later import: the import is
        refused before it writes anything. Control: the same newer directory cited by T1's record
        gives the round-1 import (copied, "not cited")."""
        old, planted = "20261130T040000Z-8e3039d8-001-z", "29991231T235959Z-00000000-001"
        branch = self.push_run("42", [(self.V1, "T1", "FAIL")])
        self.fresh_records(refs=[f"evidence/{old}"], extra=[(old, "T1", "PASS"), (planted, "T1", "PASS")])
        before = self.evidence_state()
        self.fake_gh(ann=branch)
        r = self.run_import()
        self.assertEqual(r.returncode, project.E_VALIDATION, r.stdout + r.stderr)
        self.assertIn(f"import refused: T1's newest run evidence/{planted} is newer than {self.V1} and its record does not cite it; nothing imported", r.stdout.splitlines())
        self.assertEqual(self.evidence_state(), before)
        self.assertEqual(list((self.base / "tmp").iterdir()), [], "a temporary copy was left behind")
        with self.subTest("control: the newer directory cited"):
            self.fresh_records(refs=[f"evidence/{planted}"], extra=[(planted, "T1", "PASS")])
            out = self.import_ok("42", branch)
            self.assertIn(f"imported {self.V1} T1 FAIL (not cited: evidence/{planted} is newer)", out)
            self.assertEqual(self.cited()["T1"], ("PASS", [f"evidence/{planted}"]))

    def test_a_new_directory_outside_the_run_id_form_is_refused(self):
        """Round 2 (the red team's R4): a directory of the run named outside the run id's form (an
        upper-case slot) is one newest_runs() and the gate's order skip: refused before anything
        is written."""
        bad = self.V1[:-1] + "A"
        branch = self.push_run("42", [(bad, "T1", "PASS"), (self.V2, "T2", "PASS")])
        self.fresh_records()
        before = self.evidence_state()
        self.fake_gh(ann=branch)
        r = self.run_import()
        self.assertEqual(r.returncode, project.E_VALIDATION, r.stdout + r.stderr)
        self.assertIn(f"import refused: {bad} is not a run directory name (<UTC second>-<revision>-<nnn>[-<slot>]); nothing imported", r.stdout.splitlines())
        self.assertEqual(self.evidence_state(), before)
        self.assertEqual(list((self.base / "tmp").iterdir()), [], "a temporary copy was left behind")

    def test_gh_naming_another_attempt_than_the_run_dirs_is_refused(self):
        self.fake_gh(attempt=2)
        self.assert_refused_whole(self.run_import(), self.run_dir.name)

    def test_a_run_id_with_a_trailing_newline_is_refused(self):
        """re.match with $ accepts '42\\n' (the audit of 77d48c91, gap 6); the id must match whole."""
        self.fake_gh()
        r = self.run_import("42\n")
        self.assertEqual(r.returncode, project.E_VALIDATION, r.stdout + r.stderr)
        self.assertIn("not <digits>", r.stdout)
        self.assertFalse(self.imported())


def native_dir(parent, name, test_id, run_id="42", attempt=1, sha_="cafe", with_ci=True):
    """A run directory as a verify job writes it (worker verification-runner, ci identity), named
    with its job slot, valid against the records written by write_all."""
    d = parent / name
    d.mkdir(parents=True)
    inputs = {"docs/ENVIRONMENT.md": sha((TMP / "docs/ENVIRONMENT.md").read_bytes())}
    combined = sha("\n".join(f"{k}={v}" for k, v in sorted(inputs.items())).encode())
    run = {"schema_version": RUN_SV, "run_id": name, "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:00:01+00:00",
           "source_revision": "deadbeef", "dirty_state": False, "dirty_paths": [], "host": {}, "target": "host", "worker": "verification-runner",
           "purpose": "unit", "commands": ["x"], "exit_code": 0}
    if with_ci:
        run["ci"] = {**CI, "run_id": run_id, "run_attempt": attempt, "sha": sha_}
    v = {"schema_version": SV, "run_id": name, "test_id": test_id, "verdict": "PASS", "oracle": "exit 0", "expected": "e", "observed": "o",
         "inputs_digest": combined, "inputs": inputs, "claim_tag": "source_backed_fact"}
    (d / "run.json").write_text(json.dumps(run)); (d / "verdict.json").write_text(json.dumps(v)); (d / "digests.json").write_text(json.dumps(inputs))
    for f in ("command.txt", "stdout.log", "stderr.log"):
        (d / f).write_text("")
    (d / "exit_code").write_text("0\n")
    return d


class AdoptNative(unittest.TestCase):
    """`adopt-native --from <dir>` (WP-81, ADR-0026 rule 5): the merge job adopts the run
    directories its own verify jobs wrote, without gh and without import.json, only when every
    directory carries the same run id and attempt (and the environment's, when present)."""
    STAMP = "20260101T000000Z-deadbeef-001"

    def setUp(self):
        recs = base_records()
        for n in ("002", "003"):
            t = copy.deepcopy(recs["tests"][0]); t["id"] = f"TST-M0-{n}"; recs["tests"].append(t)
        write_all(recs)
        for sub in ("evidence", "artifacts", "artifacts2"):
            if (TMP / sub).exists():
                shutil.rmtree(TMP / sub)
        (TMP / "evidence").mkdir()
        self.src = TMP / "artifacts"
        for slot, n in zip("abc", ("001", "002", "003")):
            native_dir(self.src, f"{self.STAMP}-{slot}", f"TST-M0-{n}")
        self.tests_before = (TMP / "docs" / "tests.json").read_bytes()
        self.saved = {k: os.environ.pop(k) for k in ("GITHUB_ACTIONS", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA") if k in os.environ}
        self.addCleanup(os.environ.update, self.saved)

    def adopt(self, *dirs):
        args = ["adopt-native"]
        for d in dirs or (self.src,):
            args += ["--from", str(d)]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = project.main(args)
        return rc, out.getvalue()

    def assert_unchanged(self, rc, out):
        self.assertEqual(rc, project.E_VALIDATION, out)
        self.assertEqual(list((TMP / "evidence").iterdir()), [])
        self.assertEqual((TMP / "docs" / "tests.json").read_bytes(), self.tests_before)

    def test_three_slots_of_one_run_are_adopted_and_their_verdicts_re_pointed(self):
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1"):
            rc, out = self.adopt()
            self.assertEqual(rc, project.E_OK, out)
            names = sorted(p.name for p in (TMP / "evidence").iterdir())
            self.assertEqual(names, [f"{self.STAMP}-{s}" for s in "abc"])
            for n in names:
                self.assertFalse((TMP / "evidence" / n / "import.json").exists(), n)
            tests = {t["id"]: t for t in json.loads((TMP / "docs" / "tests.json").read_text())["records"]}
            for slot, n in zip("abc", ("001", "002", "003")):
                self.assertEqual(tests[f"TST-M0-{n}"]["verdict"], "PASS")
                self.assertEqual(tests[f"TST-M0-{n}"]["evidence_refs"], [f"evidence/{self.STAMP}-{slot}"])
            # native to this very run: strict validation accepts them without a receipt
            self.assertEqual(project.validate_records(verbose=False, strict=True), project.E_OK)
        self.assertIn("adopted 3 run(s)", out)

    def test_off_the_runner_nothing_is_adopted(self):
        """Fail closed like the validator's native rule: no GITHUB_ACTIONS, or any of the run id,
        attempt and sha missing from the environment, and nothing is native."""
        self.assert_unchanged(*self.adopt())
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1", GITHUB_SHA=""):
            self.assert_unchanged(*self.adopt())
        with ci_env(GITHUB_RUN_ID="", GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="cafe"):
            self.assert_unchanged(*self.adopt())

    def test_a_set_mixing_another_sha_is_refused_whole(self):
        native_dir(self.src, f"{self.STAMP}-d", "TST-M0-001", sha_="beef")
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="cafe"):
            rc, out = self.adopt()
        self.assert_unchanged(rc, out)
        self.assertIn(f"{self.STAMP}-d", out)

    def test_a_set_of_another_sha_than_the_environments_is_refused(self):
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="beef"):
            self.assert_unchanged(*self.adopt())

    def test_an_empty_set_is_refused(self):
        empty = TMP / "artifacts2"; empty.mkdir()
        (empty / "stray").mkdir()  # a directory with no verdict.json is no run
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1"):
            rc, out = self.adopt(empty)
            self.assert_unchanged(rc, out)
            self.assertIn("no run director", out)
            rc, out = self.adopt(self.src, empty)  # one --from holding no run dir
            self.assert_unchanged(rc, out)
            self.assertIn(str(empty), out)

    def test_a_set_mixing_another_attempt_is_refused_whole(self):
        native_dir(self.src, f"{self.STAMP}-d", "TST-M0-001", attempt=2)
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1"):
            rc, out = self.adopt()
        self.assert_unchanged(rc, out)
        self.assertIn(f"{self.STAMP}-d", out)

    def test_a_set_mixing_another_run_is_refused_whole(self):
        native_dir(self.src, f"{self.STAMP}-d", "TST-M0-001", run_id="41")
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1"):
            rc, out = self.adopt()
        self.assert_unchanged(rc, out)
        self.assertIn(f"{self.STAMP}-d", out)

    def test_a_set_of_another_run_than_the_environments_is_refused(self):
        with ci_env(GITHUB_RUN_ID="43", GITHUB_RUN_ATTEMPT="1"):
            self.assert_unchanged(*self.adopt())
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="2"):
            self.assert_unchanged(*self.adopt())

    def test_a_dir_without_ci_identity_is_refused(self):
        """Refused for its missing identity, by name: the directory shares TST-M0-001 with the
        set's own -a, so the refusal of two new runs of one test (WP-98) would refuse the set too,
        and without the reason this case no longer showed the identity check (M186 survived the
        gate of run 44173640261)."""
        native_dir(self.src, f"{self.STAMP}-d", "TST-M0-001", with_ci=False)
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1"):
            rc, out = self.adopt()
        self.assert_unchanged(rc, out)
        self.assertIn(f"{self.STAMP}-d carries no ci identity", out)

    def test_a_duplicate_run_id_is_refused(self):
        other = TMP / "artifacts2"
        native_dir(other, f"{self.STAMP}-a", "TST-M0-001")
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1"):
            rc, out = self.adopt(self.src, other)
        self.assert_unchanged(rc, out)
        self.assertIn(f"{self.STAMP}-a", out)

    def test_two_new_runs_of_one_test_id_are_refused_whole(self):
        """WP-98 (the audit of WP-96): attach_evidence replaces a test's reference, so of two new
        runs of one test (two slots, or two shards each writing the gate's verdict) the last
        attached would win, and a PASS could cover a FAIL. Two NEW directories naming one test id
        adopt nothing, in one source or across two; committed directories of one test id beside
        new ones are skipped, never compared (test_committed_dirs_of_other_runs_...)."""
        native_dir(self.src, f"{self.STAMP}-d", "TST-M0-001")
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1"):
            rc, out = self.adopt()
        self.assert_unchanged(rc, out)
        for s in ("TST-M0-001", f"{self.STAMP}-a", f"{self.STAMP}-d"):
            self.assertIn(s, out)
        shutil.rmtree(self.src / f"{self.STAMP}-d")
        other = TMP / "artifacts2"
        native_dir(other, f"{self.STAMP}-e", "TST-M0-002")
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1"):
            rc, out = self.adopt(self.src, other)
        self.assert_unchanged(rc, out)
        for s in ("TST-M0-002", f"{self.STAMP}-b", f"{self.STAMP}-e"):
            self.assertIn(s, out)

    def test_a_run_id_already_in_evidence_is_skipped_and_the_new_ones_adopted(self):
        """Each job's evidence/ artifact and the merge job's checkout hold every committed directory
        (verify.yml upload-artifact path: evidence/): a directory already under evidence/ is skipped
        and counted, never adopted again (the audit of WP-81, C2)."""
        native_dir(TMP / "evidence", f"{self.STAMP}-a", "TST-M0-001")
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1"):
            rc, out = self.adopt()
        self.assertEqual(rc, project.E_OK, out)
        self.assertEqual(sorted(p.name for p in (TMP / "evidence").iterdir()), [f"{self.STAMP}-{s}" for s in "abc"])
        tests = {t["id"]: t for t in json.loads((TMP / "docs" / "tests.json").read_text())["records"]}
        before = {t["id"]: t for t in json.loads(self.tests_before)["records"]}
        self.assertEqual(tests["TST-M0-001"], before["TST-M0-001"])  # the skipped one is not re-attached
        self.assertEqual(tests["TST-M0-002"]["evidence_refs"], [f"evidence/{self.STAMP}-b"])
        self.assertIn("skipped 1 run(s) already under evidence/", out)
        self.assertIn("adopted 2 run(s)", out)

    def test_committed_dirs_of_other_runs_are_skipped_and_this_runs_adopted(self):
        """The mixed artifact: older committed directories (no ci identity, or another run's) next
        to this run's slots, in one source and repeated in a second source: the old ones are
        skipped wherever they appear (a skipped directory is no duplicate), the new ones adopted."""
        old = ["20251017T210133Z-c049336e-001", "20251018T000000Z-c049336e-001"]
        other = TMP / "artifacts2"
        for parent in (TMP / "evidence", self.src, other):
            native_dir(parent, old[0], "TST-M0-001", with_ci=False)
            native_dir(parent, old[1], "TST-M0-002", run_id="41", sha_="beef")
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1"):
            rc, out = self.adopt(self.src, other)
            self.assertEqual(rc, project.E_OK, out)
            self.assertEqual(sorted(p.name for p in (TMP / "evidence").iterdir()), sorted(old + [f"{self.STAMP}-{s}" for s in "abc"]))
            tests = {t["id"]: t for t in json.loads((TMP / "docs" / "tests.json").read_text())["records"]}
            for slot, n in zip("abc", ("001", "002", "003")):
                self.assertEqual(tests[f"TST-M0-{n}"]["evidence_refs"], [f"evidence/{self.STAMP}-{slot}"])
        self.assertIn("skipped 4 run(s) already under evidence/", out)
        self.assertIn("adopted 3 run(s)", out)

    def test_a_new_dir_of_another_run_next_to_committed_ones_is_refused_whole(self):
        native_dir(TMP / "evidence", f"{self.STAMP}-a", "TST-M0-001")
        native_dir(self.src, f"{self.STAMP}-d", "TST-M0-001", run_id="41")
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1"):
            rc, out = self.adopt()
        self.assertEqual(rc, project.E_VALIDATION, out)
        self.assertIn(f"{self.STAMP}-d", out)
        self.assertEqual(sorted(p.name for p in (TMP / "evidence").iterdir()), [f"{self.STAMP}-a"])
        self.assertEqual((TMP / "docs" / "tests.json").read_bytes(), self.tests_before)

    def test_nothing_new_to_adopt_is_refused(self):
        for slot, n in zip("abc", ("001", "002", "003")):
            native_dir(TMP / "evidence", f"{self.STAMP}-{slot}", f"TST-M0-{n}")
        with ci_env(GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1"):
            rc, out = self.adopt()
        self.assertEqual(rc, project.E_VALIDATION, out)
        self.assertIn("nothing new to adopt", out)
        self.assertEqual((TMP / "docs" / "tests.json").read_bytes(), self.tests_before)

class GoverningInputs(unittest.TestCase):
    """WP-195 (the owner's control 3): the governing files (the two workflows, the judge and the
    readers it runs: project.GOVERNING_INPUTS) are among the inputs of every verdict the tool
    writes, with their digests, and Cargo.toml and Cargo.lock among those of every verdict that
    rests on a build. The inputs are computed by the code the commands run (target_inputs,
    host_case_inputs, write_verdict) on a synthetic tree under TMP."""

    BUILT = ("Cargo.toml", "Cargo.lock")

    def setUp(self):
        self.files = {}
        for rel in (*project.GOVERNING_INPUTS, *self.BUILT, "tests/mutants.py"):
            p = TMP / rel; p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"synthetic {rel}\n"); self.files[rel] = sha(p.read_bytes())
            self.addCleanup(p.unlink)

    def verdict_of(self, test_id, inputs):
        rid = f"20260101T000000Z-governing-{test_id.lower()}"
        d = TMP / "evidence" / rid; d.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, d, True)
        project.write_verdict(d, rid, test_id, "PASS", "o", "e", "o", inputs)
        return json.loads((d / "verdict.json").read_text())["inputs"]

    def assert_named(self, inputs, paths, what):
        for rel in paths:
            self.assertEqual(inputs.get(rel), self.files[rel], f"{what}: {rel} with its sha256")

    def test_every_kind_of_verdict_names_the_governing_files_with_their_digests(self):
        art = TMP / "build" / "kernel.efi"; art.parent.mkdir(parents=True, exist_ok=True); art.write_bytes(b"image")
        self.addCleanup(shutil.rmtree, TMP / "build", True)
        kinds = {}
        for name in ("pc-qemu", "virt-qemu-aarch64"):  # a guest case of each cargo target, and its build test
            t = json.loads((REPO / "platform" / name / "target.json").read_text())
            kinds[f"build test of {name}"] = (t["build"]["test_id"], project.target_inputs(t))
            kinds[f"guest case of {name}"] = ("TST-GUEST", project.target_inputs(t) | {"build/kernel.efi": sha(b"image")})
        for suite, tid in (("M2", "TST-M2-MUTANTS"), ("M6-GATE", "TST-M6-MUTANTS"), ("M5", "TST-M5-UI-UNIT"), ("M6", "TST-M6-ENDED-REPLY"), ("M5", "TST-M5-BIDI")):
            case = next(c for c in REAL_HOST_SUITES[suite] if c["id"] == tid)
            kinds[f"{tid} (rests on a build)"] = (tid, project.host_case_inputs(case))
        for what, (tid, inputs) in kinds.items():
            with self.subTest(what):
                got = self.verdict_of(tid, inputs)
                self.assert_named(got, project.GOVERNING_INPUTS, what)
                self.assert_named(got, self.BUILT, what)
        # The host test through the command itself: cmd_test_host_case runs it and writes its verdict.
        case = {"id": "TST-HOST-GOVERNED", "command": ["python3", "-c", "print('\\nOK')"], "oracle": "o", "inputs": [], "input_globs": []}
        before = set((TMP / "evidence").iterdir()) if (TMP / "evidence").exists() else set()
        self.assertEqual(project.cmd_test_host_case(case), 0)
        (d,) = set((TMP / "evidence").iterdir()) - before
        self.addCleanup(shutil.rmtree, d, True)
        got = json.loads((d / "verdict.json").read_text())["inputs"]
        self.assert_named(got, project.GOVERNING_INPUTS, "a host test")
        for rel in self.BUILT:  # a python host test rests on no build
            self.assertNotIn(rel, got)
        self.assertNotIn("tests/mutants.py", got)

    def test_the_cargo_targets_and_the_marked_host_tests_rest_on_the_lock(self):
        # Round 2, T6 (S2): the lock enters through the code (target_inputs), not the editable record.
        for t in sorted((REPO / "platform").glob("*/target.json")):
            tj = json.loads(t.read_text())
            cargo = any(step[0] == "cargo" for step in tj["build"]["steps"])
            self.assertEqual(cargo, t.parent.name != "pc-qemu-e0", t.parent.name)
            got = project.target_inputs(tj)
            for rel in self.BUILT:
                self.assertEqual(got.get(rel), self.files[rel] if cargo else None, f"{t.parent.name}: {rel}")
        gates = [c for cs in REAL_HOST_SUITES.values() for c in cs if c["id"].endswith("-MUTANTS")]
        self.assertEqual(len(gates), 5)
        for c in gates:
            self.assertIn("tests/mutants.py", c["inputs"], c["id"])

    # Round 2, T2: a host test whose file runs cargo (a list element "cargo") rests on a build and
    # is marked so (`"builds": True` in its HOST_SUITES entry, beside its command). Two files name
    # cargo in lists without running it: tests/test_ci_workflows.py reads the workflows' cargo
    # lines, tests/test_mutants_harness.py the harness's command lines.
    NAMES_CARGO_WITHOUT_BUILDING = {"TST-M0-003", "TST-M0-005"}

    def test_a_host_test_whose_file_runs_cargo_is_marked_as_resting_on_a_build(self):
        import re
        runs_cargo = {f"tests/{f.name}" for f in (REPO / "tests").glob("*.py")
                      if re.search(r"""["']cargo["'] *,""", f.read_text(encoding="utf-8"))}
        self.assertIn("tests/test_text.py", runs_cargo)
        seen = []
        for c in (c for cs in REAL_HOST_SUITES.values() for c in cs):
            if set(c["command"]) & runs_cargo and c["id"] not in self.NAMES_CARGO_WITHOUT_BUILDING:
                seen.append(c["id"])
                self.assertTrue(project.rests_on_build(c), f"{c['id']} runs cargo but is not marked")
                self.assertIs(c.get("builds"), True, c["id"])
        for tid in ("TST-M5-BIDI", "TST-M5-SHAPING", "TST-M5-GLYPHS", "TST-M2-MUTANTS", "TST-M6-MUTANTS"):
            self.assertIn(tid, seen)

    def test_the_readers_the_judge_runs_are_governing(self):
        # Round 2, T1: derived from tools/project.py's own source (a tool it imports through
        # spec_from_file_location or executes as ROOT / "tools" / <file>) and from every target's
        # host_checks (a tools/*.py a case is told to run). It cannot see a path built at run time
        # from pieces, a tool a tests/*.py host test runs (that test's own inputs), nor a workflow step.
        import re
        src = (REPO / "tools" / "project.py").read_text(encoding="utf-8")
        found = {f"tools/{n}" for n in re.findall(r'(?:parent|"tools") / "(\w+\.py)"', src)}
        for t in sorted((REPO / "platform").glob("*/target.json")):
            for case in (c for cs in json.loads(t.read_text()).get("suites", {}).values() for c in cs):
                for check in case.get("host_checks", []) + [x for ph in case.get("phases", []) for x in ph.get("host_checks", [])]:
                    found |= {a for a in check if re.fullmatch(r"tools/\w+\.py", a)}
        for rel in ("tools/fat32.py", "tools/schemas_gen.py", "tools/screen.py", "tools/transcript.py", "tools/text_check.py"):
            self.assertIn(rel, found)
        for rel in sorted(found):
            self.assertIn(rel, project.GOVERNING_INPUTS, f"{rel} is run by the judge or a case but is no governing input")

    @staticmethod
    def tree_paths(node):
        """The tree files a target.json fragment names (a string that is a file of the repository)."""
        if isinstance(node, dict):
            for v in node.values():
                yield from GoverningInputs.tree_paths(v)
        elif isinstance(node, list):
            for v in node:
                yield from GoverningInputs.tree_paths(v)
        elif isinstance(node, str) and re.fullmatch(r"[\w./-]{1,200}", node) and not node.startswith("/") and (REPO / node).is_file():
            yield node

    def test_what_a_guest_case_names_is_among_its_targets_inputs(self):
        # Round 2, T6 (S1, S5): for every case, phase and the boot oracle of each target, every tree
        # file it names (expect files, host_checks arguments, disk_files sources, lab files) is
        # matched by the target's inputs or input_globs or is governing; so are the files under
        # platform/<target>/ the code reads unnamed (the registry entries, the manifests) and every
        # user/**/Cargo.toml of the cargo targets. Out: docs/schemas/*.json (applied live at every
        # validation), tools/pre-merge.sh (judges no verdict).
        counted = 0
        for t in sorted((REPO / "platform").glob("*/target.json")):
            tj = json.loads(t.read_text()); b = tj["build"]
            covered = set(b["inputs"]) | set(project.GOVERNING_INPUTS)
            for g in b.get("input_globs", ()):
                covered |= {str(x.relative_to(REPO)) for x in REPO.glob(g) if x.is_file()}
            named = set(self.tree_paths([tj.get("suites", {}), tj.get("boot_oracle", {}), tj.get("lab", {})]))
            named |= {str(x.relative_to(REPO)) for x in t.parent.rglob("*") if x.is_file()}
            if any("user/" in " ".join(step) for step in b["steps"]):  # a target that builds the user programs
                named |= {str(x.relative_to(REPO)) for x in REPO.glob("user/**/Cargo.toml")}
            counted += len(named)
            self.assertEqual(sorted(named - covered), [], t.parent.name)
        self.assertGreater(counted, 2)
        own = next(c for c in REAL_HOST_SUITES["M0"] if c["id"] == "TST-M0-007")
        self.assertIn("platform/*/target.json", own["input_globs"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
