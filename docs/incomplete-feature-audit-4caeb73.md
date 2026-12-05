# Incomplete features after PR #185

Reviewed baseline: `4caeb73e643f4efb3b47e700ffb1e1bf95e7ba0f` (master).
Date: 2026-12-02. Working branch: `arena/87c4a944-sshboss`.

This is a bounded source audit and scheduling plan, not a full certification.
The [previous audit](incomplete-feature-audit-57a45d3.md) remains historical.
Cargo/rustc are absent locally. No Rust, native GUI, Android device or production
server test was run here. The five latest master workflows for this baseline
were in progress when inspected; no pass/fail verdict is inferred.

## Already landed; do not schedule as absent implementation

- PR #183: chooser retry/path diagnostics, Android artifact/user-image attribution
  and conditional S3 directory marker creation. A condition on a marker is not
  an atomic reservation of a whole prefix.
- PR #184: cleanup error visibility and authenticated legacy selective-import
  material reservations/recovery, including partial-write and barrier fixtures.
  Desktop container transactions already existed. Exhaustive process/power-loss
  acceptance is not established just by those source fixtures.
- PR #185: file-level citation inventory, resume/move design contracts, 92
  refusal-request scenarios in Rust fixtures and POSIX-only gating of shell
  fixture execution. It did **not** enable GUI upload resume or provider moves.
  Windows confirmation of the harness fix and runtime execution of the new
  Rust fixtures remain separate from the implementation.

## Current incomplete-feature inventory and development chunks

Order is a reviewable work sequence, not severity ranking. Chunk 1 is the small
local implementation started now; P1 runtime work in chunk 2 should run in
parallel on a toolchain/native runner. Refusals must not be removed without the
specified safety contract or product/security decision.

| Chunk | Priority / kind | Incomplete behavior and source | Deliverable / acceptance |
| --- | --- | --- | --- |
| **1. Named-case evidence inventory** | P3 tooling | `report_test_evidence.py` originally lists mapped files, not which named Rust cases capability rows cite. A mapped file can contain uncited cases. | Deterministic per-file named/cited/uncited sets, alias deduplication and fixtures. Keep cfg/ignored/non-runnable limitations visible. Never promote ledger status from a citation. **Started below.** |
| **2a. Recovery/runtime gate** | P1 acceptance and targeted development | Engine `restore_journal.rs`, engine/service backup and legacy staging now implement ownership but lack comprehensive actual service process-kill boundaries and power-loss acceptance. | Run compiler/engine/service matrices on Linux/Windows and packaged Android; add missing actual publication-boundary kills and repeated recovery, preserve shared bytes and desktop transactions. Separate power-loss evidence. |
| **2b. Native chooser reliability** | P1 investigation | Earlier master 57a45d3 Debian package smoke timed out closing the chooser with an existing backup path, despite bounded reopen/re-entry. `native_chooser.py` and `desktop_vault_lifecycle_smoke.py` have retries, not a proven diagnosis. | Inspect focus, location entry and selected-path delivery under actual AT-SPI/GTK; reproduce before changing selection logic. Keep first-failure diagnostics and fail closed; no unbounded retry or success on cancellation. Check current baseline CI separately. |
| **3. Dependency reproducibility** | P2 build | No tracked `Cargo.lock`; floating native dependency inputs. | Toolchain-generated reviewed dependency lock policy, locked CI where applicable, repeated artifact comparison; never hand-author resolution. |
| **4a. Conditional GUI upload resume** | P2 capability/design approval | GUI upload resume still refused. ASCII and verified SAF resume refused; FTP/SFTP cannot pin snapshots. See `resume-capability-contract.md`. | Choose one conditional protocol and owned stage/checkpoint strategy first; source identity, prefix/part verification, concurrent ownership and conditional final publication. WebDAV range GET does not establish range write support. Keep other modes refused. |
| **4b. Provider/directory moves** | P2 capability/provider design | SAF-to-remote lacks conditional deletion; cross-server/non-WebDAV directory moves, masked and overwrite moves restricted. See `safe-move-contract.md` and service guards. | Require delete of exactly the verified source identity/version, partial/unknown outcome UX, cancellation/retry rules and manifest-based directory work. No generic copy/delete fallback. |
| **5. Interactive conflicts** | P2 interaction design | Queue Ask refuses rather than suspends for a user decision; multi-source preflight has no production caller. `queue.rs` plus service handlers. | Pending decision identity, polling/UI state, cancellation and destination revalidation before mutation. Preserve separate self-copy/overlap guards. |
| **6a. Viewer/tunnel combinations** | P2 optional security expansion | Separate-port tunneled SPICE and X11/Waypipe jump forwarding restricted; RDP ticket secret handoff absent by design. `ssh-tunnels.md`, remote desktop handlers. | Approve combinations and local trust boundary; secure viewer-specific secret channel, both forward lifetimes and cleanup; never plaintext ticket/argv passwords. |
| **6b. Kerberos extensions** | P2 optional protocol/security | GSSAPI KEX unsupported, Android lacks system GSSAPI runtime; destination settings do not imply jump delegation. `proto/src/gssapi.rs`, tunnel docs. | Threat model before expansion; production AD, expired tickets and cross-realm tests for existing Linux GSSAPI/Windows SSPI separately. |
| **6c. Saved temporary S3 tokens** | P2 product decision | Connection-time tokens exist; saving is refused in service save-session handler. | Decide persistence policy before implementing encrypted keep/clear, expiry UX and backup rules. |
| **7. External acceptance matrix** | P2 evidence | Physical SAF/share/lifecycle, native desktop/file-manager behavior, production servers/proxies, upstream XML samples, Debian upgrades and security review. | Exact environment/artifact/command/result records; fixture/headless/loopback results establish only exercised behavior. |

The ledger remains 187 entries / 78 verified and 119 granular capabilities /
47 capability gaps. Those gaps include evidence and scope decisions; they are
not 47 missing implementations. Retired standalone CLI/.NET/PowerShell,
recursive SCP directory streams, extra languages and multi-user deployment are
not newly approved backlog. Existing Keystore, Windows URL registration, FTPS
field mapping, secret keep semantics and pane generations should not be
reopened as absent based on old audit prose.

## Chunk 1 implementation and boundaries

Extended `tools/report_test_evidence.py` to read capability `checks`, merge suite
aliases by source file and emit sorted `named_tests`, `cited_names` and
`uncited_names` in JSON plus a Markdown named-case table. The lexical test
pattern follows the parity validator's Rust citation pattern. A helper function
is not a named test merely because it appears in a citation. Unknown suite
aliases confer no coverage. Existing `not_runnable` declarations remain visible.

Measured baseline: **763 attributes in 88 files**, **229 attributes in 50
unmapped files**. Named-case extraction yields **293 cited and 467 uncited
file/name pairs**. These are not execution counts: names duplicated within a
file collapse, macros/comments can affect lexical matching, and cfg/ignore gates
are not evaluated. A cited ignored case can remain unexecuted; a non-runnable
suite citation is not repaired or promoted by this report. The parity validator
remains the authority for invalid ledger citations. This tool does not parse
Rust module-qualified identities or claim percentage behavioral coverage.

Added a fixture covering async/ignored/cfg cases, aliases repeated across rows,
duplicate names, a cited helper, an unknown suite, deterministic output and
preserved blocked-suite declarations. Existing report fixtures also run. CI
already executes this Python test module from PR #185; no new trigger needed.

```sh
python3 tools/report_test_evidence.py
python3 tools/report_test_evidence.py --json
python3 -m unittest discover -s tools/tests -p test_test_evidence_report.py
```

No application capabilities, safety refusals, suite-source mappings or ledger
verification statuses changed. Future steps can attach actual per-platform run
results to these pointers, rather than equating source citations with evidence.

Validation: **333 Python tests, OK (12 skipped)**. Focused report suite: three
tests passed. Parity, CI execution inventory, hygiene, shared frontend,
platform conversion and whitespace checks pass. No Rust/native/provider tests
were executed locally.

## Chunk 2 implementation: verified native chooser entry

Replaced the native restore fixture's unobserved Ctrl+L/type/Return sequence
with explicit visible chooser activation, bounded waiting for its focused
editable location widget, AT-SPI text setting/readback and activation of the
sensitive Open button scoped to that chooser. Missing/ambiguous windows,
missing widgets, refused text or mismatched text cannot count as selection.
The outer helper still requires chooser closure, retries the entire selection
at most twice and preserves the first timeout diagnostics. It never turns
cancellation into success. File paths are not read from arbitrary/password
widgets; only the focused editable node in the file chooser is queried.

Added injectable `enter_verified_path` plus tests for ordered focus/entry/
readback/acceptance, absent/refused/mismatched fields, and a full bounded retry
where the wrong path is never accepted. Existing canonical-path/missing-target/
retry exhaustion tests remain. This hardens a concrete observability gap but
does **not** establish the prior timeout's root cause or native GTK acceptance.
The keyboard-focus and AT-SPI assumptions still need the real packaged smoke.
No extra automatic retry and no xfail were added.

### Chunk 2a validation status

Baseline **4caeb73**, not this branch: Debian run
[47043932733](https://github.com/unsubstantiation/SSHBoss/actions/runs/47043932733)
has a successful Linux checks/unit job and a failed native vault-lifecycle
package step. Windows run
[47043932797](https://github.com/unsubstantiation/SSHBoss/actions/runs/47043932797)
succeeded. Android run
[47043932549](https://github.com/unsubstantiation/SSHBoss/actions/runs/47043932549)
has a successful signed release job but failed in **Download the signed release
APK** in the separate user-image job; do not label that a device-security or
recovery test failure. Backup portability and X2Go also succeeded at baseline.
These results do not validate new branch code.

Local cargo/rustc, Xvfb and xdotool are absent. Actual service publication-boundary
process kills, packaged chooser execution and power-loss acceptance therefore
remain open; this turn implements the chooser portion, not all of chunk 2.
Run the engine/service recovery suites on a Rust-enabled runner and the native
vault lifecycle under its existing Debian environment before claiming closure.

Validation after this increment: seven chooser helper tests pass; full Python
suite **336 tests, OK (12 skipped)**; syntax, parity, hygiene and whitespace
checks pass. The native fixture explicitly requires the English GTK `Location`
accessible name (optional trailing colon), consistent with its existing English
`Select File`/`Open` selectors; an unexpected widget fails closed rather than
writing to a search field. This exact native selector still requires CI.

### Chunk 2a: actual service import process-death fixture

Added `legacy_import_process_death_recovers_service_publication_boundaries`.
For each of eight independent target vaults it starts the real service legacy
import transaction in a child test executable, pauses at a test-only boundary,
kills/reaps the child, unlocks a fresh vault and runs locked engine recovery.
Boundaries: journal reservation, exclusive material create, file write/sync,
keys-directory sync, configuration-directory sync, sessions publication,
before journal commit and successful commit. Prior-to-commit cases require
byte-identical original sessions, only the unrelated pre-existing shared key
remaining, and idempotent subsequent recovery. Post-commit requires retained
new sessions/material with no pending recovery. Shared encrypted bytes must
survive every case. Child readiness is bounded at 90 seconds; timeouts/failures
still kill and reap before assertions.

Hooks are cfg(test), thread-local and armed only in the child test. They do not
add production environment-controlled fault injection or interfere with other
parallel tests. The fixture exercises the service wrapper and its actual material
publication helper, rather than reproducing the transaction in an engine-only
fixture. It pauses at the first occurrence of each material boundary, not every
file or host-key/preset/reconnect publication. TLS, shared-metadata backfill,
store durability faults and recovery interruption retain their existing separate
fixtures; exhaustive crash/power-loss coverage is not claimed.

Static parity/report, hygiene, CI execution inventory (764 Rust attributes) and
whitespace checks pass. **The new Rust fixture is uncompiled and unexecuted**:
Cargo/rustc are unavailable locally. Required next command on Linux and Windows:

```sh
cargo test -p sshboss-service legacy_import_process_death -- --nocapture
```

Follow with the full engine/service suites and packaged native/Android checks.
Do not promote crash-safety status based on source fixtures or Python results.

#### Stronger reopening assertions and ninth crash boundary

The service fixture now preserves a real pre-existing `original` session and
its protected host-key file, and passes the loaded original store into import
rather than an empty replacement. Source export includes a new host-key entry;
a ninth `hostkeys-published` stop exercises its actual protected save before
commit. Every pre-commit recovery must restore both store files byte-for-byte,
retain the original session and remove the imported session. After successful
commit, the imported private-key reference must resolve/decrypt to the original
fixture bytes with its matching public text; file presence alone is not enough.
The unrelated shared encrypted key must still survive all nine boundaries.

This supersedes the eight-boundary count above. Preset/reconnect publication,
per-file repetition, TLS-specific process termination and power-loss coverage
remain separate gaps. Static gates pass; all new Rust assertions still require
compiler/runtime validation.

#### Verify the pre-recovery crash state

The process-death fixture now checks persisted state **before** invoking
recovery, so an incorrectly placed pause cannot be hidden by successful rollback.
It requires a pending journal at every pre-commit stop and none after commit;
sessions and host-key bytes must change only at their named publication stops.
Reservation must leave no new material, creation exactly one empty file, writing
one non-empty file, and later barriers the complete three-file SSH material set.
The original post-recovery and decryptability assertions remain. This reduces
fixture false-positive risk but remains source-only until Rust execution.

For this Rust-assertion-only follow-up, parity/report, CI inventory, hygiene and
whitespace gates pass. The prior 336-test Python result is not a Rust verdict;
the full Python suite was not rerun for this follow-up. PR #186 stays draft.

#### Exercise actual accessibility field selection logic

Extracted the native fixture's `focused_location_entry` predicate into its
AT-SPI-independent helper module, and made the real fixture call that helper.
It requires exactly one focused editable Location entry/text node among the
showing chooser descendants supplied by the caller; ambiguity now returns no
selection rather than choosing the first node. Names accept the existing
English Location/Location-colon spellings and surrounding whitespace. Stale,
read-only, unfocused, search and password fields cannot authorize entry; no
editable interface is queried for an unrelated/password field. A regression
fixture exercises these branches against node doubles, including two matching
nodes. This tests selector control flow, not GTK accessibility fidelity or
window focus behavior; the native CI gate remains open.

Selector follow-up validation: eight chooser tests and full Python suite
**337 tests, OK (12 skipped)**; syntax, hygiene and whitespace checks pass.
No Rust or native GTK execution was performed.
