# Reconciling the `e8bfe7b` audit with the master audits

Branch `arena/3ef3bdbe-sshboss`, base `3300b352` (`master`, after PR #193).
Written 2026-12-02, after two of the thirteen rows in
[incomplete-feature-audit-e8bfe7b.md](incomplete-feature-audit-e8bfe7b.md) were
found to be wrong against the tree.

## Why this document exists

The `e8bfe7b` audit was assembled from the
[2026-12-02 review](incomplete-feature-review-2026-12-02.md), whose rows are
stated against its own baseline `c01fc508`, plus the parity ledger and a source
read. It did **not** reconcile against the repo's newest master audit,
[ac42a98](incomplete-feature-audit-ac42a98.md) (baseline `ac42a989`), which is
the document `master` itself treats as current. Two consequences were found:

* `R1` and `R2` were fixed on `master` after the review was written. The audit
  repeated the review's "missing" wording for both.
* One of the confirming greps was case-sensitive. `rg -n "If-None-Match"
  crates/sshboss-proto/src/s3.rs` returns nothing because the code writes the
  lowercase header name `if-none-match` (`s3.rs:2104`). That miss is what let
  `R1` survive into the audit as a source race.

Rows that came out of the same grep-and-inherit method are therefore treated as
unverified below, not as findings.

## What is actually closed

| Row | Closed by | Evidence |
| --- | --- | --- |
| `R1` S3 marker creation | PR #183 `6077dff` ("Harden CI attribution and S3 folder-marker creation") | `s3.rs:2104` sends `if-none-match: *` on the marker PUT and maps `409`/`412` to a conflict; the comment states the slashless-key/prefix limit. `.github/workflows/*` and the master audit at `ac42a98:48` already record it as implemented. |
| `R2` selective-import journal | PR #184 `57a45d38`, widened by PR #189 `ac42a989` | See [selective-import-recovery-verification.md](selective-import-recovery-verification.md): reservations for every staged key/TLS/public/label path, 11-boundary process-death matrix, CI steps green at `57a45d38` and `ac42a989`. |

Both were real at `c01fc508`; neither is a gap at `3300b352`.

## How the thirteen rows relate to the master audit's chunks

The `ac42a98` audit schedules seven chunks. Mapping, at `3300b352`:

| `e8bfe7b` row | `ac42a98` chunk | Status at `3300b352` |
| --- | --- | --- |
| 1 `R1` marker | (named in the text, not a chunk) | Closed, #183 |
| 2 `R2` journal | (delivered by #184/#189) | Closed; sibling gap open (below) |
| 3 `R5` viewer/tunnel | 6 "optional protocol/security extensions" | Open product decision. The tunneled-SPICE TLS-port refusal is present (`lib.rs:11953`); viewers still reach the server through an unauthenticated loopback forward (`tunnel.rs:303`, `:470`), which is the part that needs a threat-model decision, not a patch. |
| 4 `R6` GSSAPI | 6 | Open decision; `url_and_raw.rs:1915` and `gssapi.rs:30` refuse `AuthGSSAPIKEX` explicitly. |
| 5 `R7` S3 tokens | 6 | Open decision; the refusal is deliberate (`lib.rs:6649` save, `:12783` export). |
| 6 `R4` SAF moves | 4b | Refused by design on this branch; expansion waits on `safe-move-contract.md`. |
| 7 `R3` resume | 4a | Open capability; waits on `resume-capability-contract.md`. |
| 8 recursive remote delete | 4a (related) | Narrowed: per-item failures are already reported and tested; only resumption of a huge tree is missing. |
| 9 server monitor parsing | 7 external acceptance | Evidence only: fixtures, no real host. |
| 10 multi-select local transfer | 5 (residual) | **Present**: both panes carry a selection set and `transfer()` sends all selected names in one request with one overwrite decision, so the row was stale. |
| 11 Windows symlink/encoding | 7 | Evidence only, and narrower than first stated: the Windows workflow now runs and passes (job `144426177110` at `ac42a989`), so what remains is symlink-privileged coverage, not "no Windows run". |
| 12 `Cargo.lock` | 3 | Still true: `ls Cargo.lock` fails; no lock in the tree. |
| 13 upload-recovery routes | 2 | Evidence only; `docs/runtime-acceptance-ac42a98.md` records the ac42a98 runs, not this branch's. |

Rows 1, 2, 8, 10 and 11 were re-derived against the tree while working through
this list; 3, 5 and 7 were also re-read and their claims hold (with 3 and 5
changed by this branch). Rows 4, 6, 9, 12 and 13 were checked at the same time
and are accurate as written.

## What that leaves

At `3300b352` there is **no undiscovered P1 source gap** in the `e8bfe7b` list.
What remains divides cleanly:

1. **Evidence** (chunks 2, 7): recovery gates, power loss, real hosts, physical
   devices. Cannot be produced here: no infrastructure, and the branch cannot
   trigger a workflow.
2. **Build policy** (chunk 3): `Cargo.lock`. Cannot be produced here: no
   `cargo`, and `crates.io` is not reachable; a hand-written lock is exactly what
   the master audit forbids.
3. **Bounded capabilities** (4a resume, 4b moves): contract-led work, each large
   enough to be its own chunk.
4. **Product decisions** (chunk 6): the S3-token question, the viewer threat
   model, GSSAPI scope. These need a decision before code, not after.
5. **One new source gap**, found while verifying `R2` and not covered by any
   master chunk: on a file-based vault, saving a site that references an external
   key file creates `.key.vault`/`.label`/`.pub` and backfills metadata for an
   existing key outside any journal (`lib.rs:13935`, `:13965`, `:12330`), with
   only in-memory cleanup (`:6704`, `:6722`). A crash leaves orphans and possibly
   added metadata — `R2`'s failure mode in a flow `R2` did not cover.

## What could and could not be executed on this branch

The page suite is executable in this environment and was run against this
branch: `npm ci` in `ui/` (registry reachable), then `npm test`, which typechecks,
builds the page and runs `node --test ui/tests/*.test.mjs`,
`source/gui/tests/ClientTest.js` and `source/gui/tests/LocalizationTest.js`.
Result: 159 node tests with 158 passing and none failing, the client suite's
checks all `ok` including the two backup-password-range cases added with the
vault-floor change, and 182 localization checks passed, on node v22.22.3. That
covers the page and localization halves of the branch's changes; the jsdom
"Not implemented: navigation" line the client suite prints is pre-existing noise,
not a failure, and the run exits 0.

The Rust cannot be run: no cargo or rustc exists here, and
`tools/tests/test_workflow_triggers.py` forbids a `pull_request` trigger, so a
branch cannot be compiled by CI either. Every Rust claim on this branch is
therefore a source read or a tree-sitter parse, and the first compile of it will
be on master after merge. `cargo`-dependent rows stay where they are for that
reason, not for lack of effort.

## Method notes for the next audit

* Grep without case sensitivity (`grep -rn -i`, or `rg -i`). Header names, XML
  tags and status strings are not consistently cased in this tree.
* Date every inherited claim. A review row names its baseline; if a PR merged
  after that baseline touches the file, the row has to be re-derived.
* Reconcile against the newest `incomplete-feature-audit-*.md` on `master`
  before scheduling anything; the chain
  `7c3d800 → 6077dff → ac42a98` is the current one.
* Prefer a two-commit check over a grep: `git show <baseline>:<file>` and the
  same file at `HEAD`, compared mechanically.
