# Legacy selective-import recovery (`R2`): verification, not a new fix

Branch `arena/3ef3bdbe-sshboss`, 2026-12-02. Scope: item 2 of
[incomplete-feature-audit-e8bfe7b.md](incomplete-feature-audit-e8bfe7b.md) and row
`R2` of the [2026-12-02 review](incomplete-feature-review-2026-12-02.md).

## Verdict

`R2` is **closed on `master`**, by PR #184 ("Journal legacy selective-import
material and recovery ownership", merge `57a45d38`) and PR #189 ("Expand
recovery crash coverage…", merge `ac42a989`). It was not closed by this branch,
and this branch changes none of the code involved.

Two things follow.

1. The review row and the audit row that call this a missing capability describe
   the state at the review's own baseline `c01fc508`, not the state of the tree.
   Both rows are corrected in this commit.
2. The acceptance criteria of review chunk 3 are already met *and executed in
   CI on `master`*, which is stronger evidence than this branch can produce for
   any new code: no `cargo` or `rustc` exists in this workspace.

What is still unproven is listed in §5 — chiefly per-assertion output, which
cannot be retrieved from this sandbox.

## 1. The gap was real at the review baseline

At the review baseline `c01fc508` the selective-merge journal recorded
configuration stores only:

```
git show c01fc508:crates/sshboss-engine/src/restore_journal.rs | grep -c reserve_new_material   # 0
git show c01fc508:crates/sshboss-service/src/lib.rs            | grep -c publish_import_material_with  # 0
git show c01fc508:crates/sshboss-service/src/lib.rs            | grep -c legacy_import_crash_boundary  # 0
git show c01fc508:crates/sshboss-engine/src/backup.rs          | grep -n reserve_selective_merge_material
# no match: only prepare_selective_merge and commit_selective_merge existed
```

So keys, TLS blobs, `.pub` and `.label` files staged by a legacy import were
created without a journal record. An interruption there left files that no
recovery pass owned, exactly as `R2` states.

## 2. What the tree does now

The same probes on the branch base `acfb38c`:

```
reserve_new_material            0 -> 15 occurrences
publish_import_material_with    0 ->  3 occurrences
legacy_import_crash_boundary    0 -> 10 occurrences
```

and the contract, as implemented:

| Guarantee | Code |
| --- | --- |
| Journal covers every store the import writes (`sessions.ini`, `sshhostkeys`, `transfer-presets.ini`, `auto-reconnect.json`, …) | `crates/sshboss-engine/src/restore_journal.rs:22` |
| Key/metadata names are limited to `keys/<32 hex>.{key.vault,tls.vault,label,pub}` | `restore_journal.rs:30` |
| A journal is created before any target changes, is never replaced, refuses to publish without a durability barrier | `restore_journal.rs:154` |
| New material ownership is appended to the live journal, paths must be absent, duplicates rejected, published atomically and synced | `restore_journal.rs:185` |
| Recovery restores stores **first**, syncs, then removes reserved new material, so a power loss cannot resurrect sessions that reference a deleted key | `restore_journal.rs:236` |
| Recovery is idempotent and removes the journal last | `restore_journal.rs:282` |
| Commit syncs stores and keys before removing the journal | `restore_journal.rs:300` |
| Unsafe journal state fails closed: `pending()` error is an error, never "no recovery needed" | `restore_journal.rs:311` |
| Public API: prepare / reserve / commit with lock and vault-capability checks | `crates/sshboss-engine/src/backup.rs:706`, `:723`, `:737` |
| Legacy import refuses to run without a prepared journal | `crates/sshboss-service/src/lib.rs:13553` |
| Legacy path always acquires the configuration lock and prepares the journal first | `lib.rs:13538`, `crates/sshboss-service/src/backup.rs:542` |
| Staging reserves **all** paths in one batch before the first exclusive create | `lib.rs:14183` (reserve), `:14185`–`:14201` (crash hooks) |
| Exclusive create cannot overwrite a pre-existing or shared key | `lib.rs:14187`, `sshboss_platform::create_private_file` uses `create_new` |
| Missing metadata for an existing key is backfilled *through* the journal | `lib.rs:14229` |
| TLS blobs and deduplicated keys use the same path | `lib.rs:14205` |
| A collision after reservation aborts instead of retrying with an unconditional write | `lib.rs:14129` |

## 3. Acceptance criteria, mapped

Review chunk 3 stop condition: *fault/crash matrix covers key bytes, metadata,
stores and journal; reopening either recovers or fails closed; pre-existing
shared keys never deleted; desktop transaction fixtures stay green.*

| Criterion | Test |
| --- | --- |
| Key bytes, TLS bytes, metadata and stores at every publication boundary | `sshboss-service` `legacy_import_process_death_recovers_service_publication_boundaries` (`lib.rs:16299`): a child process is killed at each of 11 boundaries — `reserved`, `created`, `written`, `keys-synced`, `material-synced`, `sessions-published`, `hostkeys-published`, `presets-published`, `reconnect-published`, `before-commit`, `committed` — and for skipped counts, so every file create/write and every batch is exercised |
| Fail closed before recovery | same test asserts `restore_recovery_required == (stage != "committed")` before touching the journal; `lib.rs` maps any unresolved journal to HTTP 503 and sets the recovery gate |
| Shared keys survive | same test seeds a shared `.key.vault`/`.pub`/`.label`, asserts byte equality after recovery at every stage; `restore_journal.rs:375` covers the journal-level case |
| Metadata-only backfill for an existing key | `lib.rs:16160` `legacy_staged_existing_key_metadata_is_tracked_for_rollback`, killed at `reserved`, first/second `created`, first/second `written`, `keys-synced`, `material-synced`, `committed` |
| Journal/publication/barrier failures | `restore_journal.rs:405`, `:433`, `:472`, `:518`, `:567`, `:620` |
| Interrupted *recovery* is retryable | `restore_journal.rs:722` |
| Desktop container transaction unchanged | the container path is a different branch (`lib.rs:13535`); the same suites run the container fixtures |

## 4. Execution evidence (master, not this branch)

`master` pushes run the `sshboss-engine` and `sshboss-service` suites inside the
Android and Windows workflows (`.github/workflows/android-build.yml` master job,
step "Exercise the Rust workspace test suites"; `.github/workflows/windows-build.yml`
step "Run the Rust workspace unit tests").

At the merge commit of #184 (`57a45d38`, 2026-12-03T03:33Z):

* Android build, job `143987404546`: **success** for "Exercise the Rust workspace
  test suites" (the job's later device smoke step failed, unrelated).
* Windows build, job `143987403907`: **success** for "Run the Rust workspace unit
  tests" (a later URL-registration smoke test failed on UTF-16 decoding).

At the merge commit of #189 (`ac42a989`, 2026-12-03T16:48Z) all five workflows
are green: Android `47154914049`, Windows `47154913587`, Debian `47154913845`,
backup portability, X2Go.

The code under test is the code in this tree: `git diff ac42a989 HEAD` on
`crates/sshboss-engine/src/restore_journal.rs` is empty, and the only diffs in
`crates/sshboss-engine/src/backup.rs` and `crates/sshboss-service/src/backup.rs`
are the unrelated `floor6` backup-password change. No `R2`-related function in
`crates/sshboss-service/src/lib.rs` differs since `ac42a989`:

```
git diff -U0 ac42a989 HEAD -- crates/sshboss-service/src/lib.rs \
  | grep -E "publish_import_material|stage_offlineotp|legacy_import|restore_journal"   # no output
```

Both suites are un-filtered on those steps apart from `--skip live_`, and neither
file contains an `#[ignore]`; the matrix tests are `cfg(linux|android|windows)`.

## 5. What this evidence does not show

* **Per-assertion output.** Job logs redirect to Azure Blob Storage, which this
  sandbox cannot reach (`EOF`); only step-level conclusions are retrievable. The
  step passing proves the command exited 0 over the whole suite, not that these
  particular names printed `ok`.
* **Device-level behaviour.** The journal tests are host tests. Android device
  behaviour of the harness is covered by the workflow's emulator step, not by
  the tests here.
* **Power loss.** The fixtures kill the process after `fsync` at named
  boundaries; they do not cut power, so on-disk ordering between the journal,
  stores and keys is reasoned about, not measured.
* **This branch.** Nothing here has been compiled on this branch; the merged
  chunks are still waiting on the compile gate the audit asks for.

## 6. Still open, and adjacent (`R2`'s remaining sibling)

The **legacy session-save** path, not the import path, still creates key
material outside any journal. With a file-based vault
(`supports_session_material_transactions() == false`), saving a site that
references an external key file runs `protect_stored_ssh_keys`
(`crates/sshboss-service/src/lib.rs:13935`) → `protect_one_ssh_key` (`:13965`),
which writes `.key.vault`, `.label` and `.pub` with
`write_exclusive_private_file`, and backfills `.pub`/`.label` for an *existing*
key through `backfill_vault_key_metadata` (`:12330`). Cleanup is the in-memory
`protected_key_files` list (`:6704`, `:6722`): it removes files only if the
process survives the failed save. A crash between material creation and
`sessions.ini` publication leaves orphaned blobs and possibly added metadata for
an existing key — the exact failure mode `R2` described, in a flow `R2` did not
cover.

Closing it would mean moving that save path onto the same
prepare/reserve/commit journal with the configuration lock and quiescence gate
the import path uses. That is a behaviour change to a hot path and is worth its
own chunk rather than being appended here.

## 7. Corrections made in this commit

* `docs/incomplete-feature-audit-e8bfe7b.md` row 2 and §5: `R2` marked closed,
  with the residual item in §6 above as its successor.
* `docs/incomplete-feature-review-2026-12-02.md` is a dated snapshot and is left
  as written; its `R2` row is accurate for `c01fc508`.
* `crates/sshboss-service/src/backup.rs:540`: the doc comment said newly staged
  key files "can remain orphaned" and that "the journal never deletes unknown
  key files". The second half is still true and load-bearing; the first half
  predates the reservation API and now contradicts it.
