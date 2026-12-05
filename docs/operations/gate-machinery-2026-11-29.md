<!-- Kept in the repository by the owner's order of 2026-11-29 (her control 4 of the gate reset: «حفظ توثيق البوابات»).
A read-only examination by a team role at HEAD d8f895a068, ordered by the owner («اعد ضبط البوابات وافحصها كامله»).
It is a reading and local scratch runs, NOT CI evidence; its line numbers are of that commit; nothing here was changed after it was written. -->

# Gate machinery examination (read-only), HEAD d8f895a068, 2026-11-29

Method: code and workflow reading; one in-process probe of the validator (patched load_json, no file
changed); `validate-records --strict` on the committed tree; `gh api` reads. Nothing edited, no CI run.
Local runs are scratch, not evidence.

Observed on the committed tree: `validate-records --strict` -> "5 error(s), 21 warning(s), 20 stale
verdict(s) [strict]" (all 5: evidence/20261129T131220Z-d5660332-001-a stale on
docs/policies/team-methodology.md, TST-M0-002 and the records citing it). HEAD is not CI-clean today.

## 1. verify.yml

- Graph: a, b, shard-1..12 have no needs; g needs shard-1..12, `if: !cancelled()` (verify.yml:813-814);
  merge needs [a, b, shard-1..12, g], `if: !cancelled()` (verify.yml:877-878).
- merge checks, in order: all three slots a, b, g left a run dir (verify.yml:908-916) -> adopt-native
  (project.py:2688-2746: GITHUB_ACTIONS, run id/attempt/sha equal, no clash) -> validate-records --strict
  (verify.yml:928-929) -> tools/pre-merge.sh (same strict, pre-merge.sh:16) -> status -> publish ->
  "A test job did not succeed": fails on any needs result failure/cancelled/skipped (verify.yml:960-964).
- continue-on-error: every upload-artifact (a missing slot then fails adopt: sound); the shard mutation
  step (verify.yml:309-310 etc.): a shard's red is never the gate's; g refuses a missing/incomplete/
  foreign shard (mutants.py:4117-4178). No job can be skipped or cancelled and leave the run green:
  merge's last step catches it; a cancelled run never concludes success (import refuses it).
- Pins: actions/checkout, upload-artifact, download-artifact pinned by SHA with tag comments
  (verify.yml:36,188,...); pinned by TST-M0-003 (oracle "pins every action it uses to a commit").
- Permissions: workflow `contents: read` (verify.yml:16-17); merge job `contents: write` (verify.yml:881-882);
  token only in the publish step env (verify.yml:944). Code of the repository runs earlier in the same job
  (adopt, strict, status) and shares its workspace and .git (core.hooksPath and global config are
  neutralised, local .git/config is not): recorded as WP-89 (M1, correction 1), planned.
- What a PR controls: on `pull_request` from a branch of this repository the workflow file comes from the
  PR's merge ref, so the PR author controls every job, including what verdicts are written and the
  write-token job. import-ci-evidence accepts the run if gh says completed/success, `workflowName` in
  ("verify","mutants") and headSha is an ancestor of HEAD (project.py:2591-2597). `workflowName` is the
  `name:` field, which any workflow file can set. Nothing checks the workflow file path or content.
- ci-evidence push: `push -f` (verify.yml:958). Forgery: anyone with contents:write (the owner, any agent
  session with a write token, any same-repo PR workflow) can force-push ci-evidence/<id> for any
  successful run id. The import then checks only that NEW dirs name the run id and attempt (project.py:
  2626-2631; the sha in run.json is not compared to headSha), one dir per test, and the validator later
  checks digests, which a forger computes. `evidence_branch_commit` is recorded, never verified to be a
  github-actions commit. Branch state: `gh api repos/ccq9/nawah-os/branches/main` -> {"protected":false};
  `.../rulesets` -> []; `.../branches/main/protection` -> 403 (unverifiable in detail). DEC-019 open
  (option C = current state). WP-89 planned.
- Tests: tests/test_ci_workflows.py classes Workflows 221, MergeJob 840, TestJobs 1259, MutationJob 1318,
  StepBudget 1448, CiEvidenceImport 1981, CheckCommit 2068, MutationHarness 2104 (contents not read line by
  line: unverified which assertions each makes).

## 2. mutants.yml

- Triggers: workflow_dispatch (input stages, default "M2 M3 M4 M5") and schedule cron "17 3 * * 1"
  (mutants.yml:12-20). A schedule runs on the default branch (main = d55dc26313, 538 commits behind HEAD).
- Whole workflow `contents: write` (mutants.yml:21-22). Checkout without credentials (mutants.yml:31-35);
  publish step `if: always()`, plain `git` with local config and hooks enabled, token in env, after hours of
  repository code in the same workspace (mutants.yml:161-180): a planted .git/hooks/pre-commit runs with
  PUSH_TOKEN. Recorded in WP-89 ("the mutants.yml publish aligned").
- Nothing in verify or the records waits for it: STALE_WARN_TESTS = M2..M5 gates (project.py:152) are
  stale-as-warning under --strict (project.py:376); only --gate errors, and no workflow or script runs
  --gate: grep of .github/ and tools/pre-merge.sh finds "--gate" only inside a step NAME string
  (verify.yml:928). Consequence: a scheduled run on old main is importable (main is an ancestor of HEAD)
  and its M2..M5 PASS, stale against today's kernel/user code, passes --strict as a warning.
- L-141: the whole M6 gate in mutants.yml does not fit its 130 min box; M6 is judged in verify only.

## 3. tests/mutants.py

- Kill: guest = project.py rc 1 with "<tid> <target>: FAIL ... run=" line; SKIPPED (rc 20, no artifact) and
  ERROR (LAB_ERROR, rc 60) never kill (mutants.py:3954-3995). Host = runner reported failures AND the case
  passes on the clean checkout (3976-3978), reason is a fixed string (3921-3923).
- Verdict: ratio >= 0.95 over valid (killed+survived) non-empty, no surviving or invalid SECURITY, no
  expected_missed, no expect_errors (mutants.py:4015-4023). Invalid with EXPECT -> expected_missed (4078).
- Merge: every shard present, its own k/n, this run's identity and target, selection equal to the rule,
  no id twice, every id decided, complete flag, union == stage (mutants.py:4131-4166). Sound as written.
- stage_of is numeric total (mutants.py:3064-3070): a mutant cannot be dropped from all stages; 640
  mutants, no duplicate ids (computed). M6 holds 514.
- Holes: (a) 99 M6 mutants are neither SECURITY nor in EXPECT (computed): if their anchor drifts or they
  stop building they become invalid and leave the ratio silently; no cap on invalid count. (b) 241 SECURITY
  M6 mutants have no EXPECT: any FAIL of a declared killer (a timeout, an unrelated marker) counts as the
  kill. (c) EXPECT names no host killer (0 entries): host kills are cause-unchecked beyond passes_clean.
- Pins: test_mutants_harness.py InvalidSecurity 404, KillCause 286, GuestKillCause 331, ShardMerge 2411,
  SecuritySet 3387, GateMapping 159, ShardMutants 2750, MutantsWorkflowMutants 3407.

## 4. validate_records (project.py:483-763, check_evidence_dir 275-381)

All modes refuse: schema errors; duplicate ids; stale_policy warn outside STALE_WARN_TESTS; missing
references; contract file missing; requirement citing evidence its test no longer cites; verified_in_scope
without evidence_refs; stage passed without gate_evidence_refs; evidence missing / incomplete / wrong
test id / exit_code mismatch / import.json invalid or not matching run.json ci / inputs_digest not
matching map; registry verdict != evidence verdict; PASS without evidence_refs; PASS with "planned" in
oracle; oracle conflicts or differing from source; status_history rules and transitions; done promising a
missing contract version; done without evidence_refs; done with a test not PASS/N/A; blocked without
blocker; blocker naming a non-open DEC; superseded rules; active/done with a dependency not done; cycles;
project-state prompt file/digest, references; owner's order unreadable.
Strict adds (errors instead of warnings): stale verdicts except STALE_WARN_TESTS; a 1.1.0 PASS without
import.json that is not native to this CI run; verified_in_scope with test not PASS; test not PASS naming a
verified requirement; passed stage with a test not PASS or gate evidence not PASS; oracle differing from
the one its evidence ran with; project-state current_task/next_action/pending decisions late.
Gate adds: no stale exemption; evidence that is a plain file (except a valid evidence/ci/<run>/jobs.json for
a done item without tests); 1.0.0 run without import.json; every test cites its newest run; unreadable run
dirs; gate evidence's test held and still citing it; source_revision a held ancestor with only
evidence/records changed; no uncommitted change outside them; project-state.json present.
Where: plain in job a (verify.yml:85-86) and mutants.yml:86; strict in merge (verify.yml:929, pre-merge.sh)
and mutants.yml:129; gate NOWHERE.
Probe (in-process, WP-182 evidence_refs patched to ["CLAUDE.md"]): strict -> no WP-182 line; gate ->
"ERROR work-items/WP-182: evidence CLAUDE.md is a file, not a run directory". So under what CI runs, a done
item may cite any existing file. By reading (690-691): a done item citing a FAIL run directory is not
refused in any mode (only its test_ids' registry verdicts are checked).
Close helper outside the repository: none found (~/.claude/skills/.../nawah-records/SKILL.md is text
rules only). Unverified that another exists.

## 5. check-commit, preflight, hygiene

- check-commit runs in job a (verify.yml:87-88), HEAD only (project.py:2524-2543). On pull_request HEAD is
  the synthetic merge commit, so it prints "names no work item" and passes (L-140, recorded). Commits
  under the head are never checked. Red blocks the run, hence the import.
- hygiene: its commands are re-run in CI (verify.yml:89-133, Rust hygiene step); the local command is a
  habit. preflight: local only, by design scratch. Nothing stops a push that skipped them; CI catches
  the substance afterwards.

## 6. Evidence integrity (inputs not among a verdict's inputs)

- Every guest verdict's inputs = target.json build.inputs + globs + kept artifact (project.py:1989). NOT
  inputs: tools/project.py (the judge itself: markers, phases, run_qemu_monitored), tools/screen.py (25
  case uses), tools/transcript.py (13), Cargo.lock, user/apps/svcmgr|authd|.../Cargo.toml,
  user/nawah-crypto/Cargo.toml, user/nawah-apps/Cargo.toml, platform/pc-qemu/apps/*.APP (computed).
- Host cargo cases (TST-M4-HASH-VECTORS, TST-M5-UI-UNIT, TST-M6-UI-UNIT, -UI-CONFIRM, -LISTVIEW-UNIT,
  -APP-REGISTRY-FUZZ, -ENDED-REPLY; project.py:2122-2186): root Cargo.toml ([profile.release]), Cargo.lock,
  rust-toolchain.toml; for libui, user/libnawah-text/Cargo.toml (its path dependency).
- TST-M0-004 (project.py:2071): test_pre_merge.py copies docs/schemas and runs the validator, which
  validates against them; docs/schemas/*.schema.json and tools/schemas_gen.py are not inputs. TST-M0-007
  lacks tools/schemas_gen.py, which project.py executes (project.py:1802-1807).
- digests_for drops a listed path that does not exist (project.py:1372) and a glob records only files
  present at run time: a file added later under the glob never stales.

## 7. M6 stage gate

WP-62 planned; depends on WP-89 (planned), WP-182/184/185/186 (gate mode, done). M6 gate_status open, no
gate_evidence_refs. Exists: validate-records --gate (WP-182, DEC-043 A, answered). Planned only: a
procedure that runs --gate (WP-62), the code-free publish job and per-attempt branches (WP-89), the
ruleset (DEC-019 open, owner action). An M6 exit condition requires evidence published by a job running
no candidate code (work-items.json:5729): not satisfiable today.

## 8. Human gates

Owner dialog: only traces are DEC records (status answered, text) and commit subjects; nothing binds a
close to it. main: {"protected":false}, rulesets [] -> anyone with write can push main; "the owner's
fast-forward" is a convention.

## Holes, ranked

1. Evidence provenance (reaches main): workflowName-only trust, force-pushable unprotected ci-evidence
   branches, PR-controlled workflow file, run.json sha not compared. Fix: DEC-019 A ruleset; import checks
   the run's workflow path via `gh api .../actions/runs/<id>` (path == .github/workflows/verify.yml or
   mutants.yml) and that the file at headSha equals the one at HEAD; per-attempt branch without -f.
   Recorded: WP-89, DEC-019; the workflow-path/content check is NEW.
2. No --gate anywhere, STALE_WARN_TESTS (reaches a passed stage or closed package): a hand edit to
   gate_status passed or a done item with a plain-file/FAIL-run evidence passes CI strict; old-main
   mutation evidence passes as a warning. Fix: a merge-job step `validate-records --gate` whenever
   docs/stages.json has a passed stage changed or a work item becomes done in the head; strict to refuse
   non-run-dir and non-PASS evidence on done items. Recorded: WP-62 (procedure); done-item evidence
   verdict/file rule under strict is NEW.
3. Missing verdict inputs (closed package): judge and readers not inputs (tools/project.py, screen.py,
   transcript.py, Cargo.lock, root Cargo.toml, schemas). Fix: add them to target.json build.inputs and
   the cargo/host cases, plus a host test deriving each case's read set. NEW (same class as
   TST-M5-LAB-TOOL).
4. Invalid mutants leave the ratio silently; SECURITY kills cause-unchecked. Fix: an invalid non-SECURITY
   mutant fails the gate unless listed in a reviewed exclusion record; EXPECT for SECURITY mutants. NEW.
5. Write token after repository code (merge job; mutants.yml unhardened). Recorded: WP-89.
6. check-commit vacuous on PR runs. Recorded: L-140.

## Reset on one commit C

1. Local scratch: validate-records, cargo fmt --all --check, hygiene, preflight (minutes; not evidence).
2. Push C, PR updated -> verify run (critical path 39 min on run 44229918866, verify.yml:9; shard cap 90).
3. workflow_dispatch mutants.yml on the branch at C, stages "M2 M3 M4 M5" (127.8 min measured for the four
   gates, job cap 345).
4. import-ci-evidence --run <verify id>, then --run mutants-<id> (minutes, needs gh).
5. validate-records --strict = 0, validate-records --gate = 0, checkpoint, tools/pre-merge.sh; commit the
   records only (--gate allows only evidence/ and record files since source_revision).
Stale again by: any change of a declared input (kernel/src/**, user/** for every mutation gate); a newer
run of a test; any non-record change after the checkpoint. False freshness persists for the files in §6.

Verdict: gate machinery not sound.
