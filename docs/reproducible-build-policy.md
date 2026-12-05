# Cargo resolution and reproducible-build policy

Current audit: chunk 4 after baseline acfb38c. Resolution capture/comparison and
source-review preparation are implemented; reviewed workspace lock adoption,
locked builds and binary reproducibility remain pending. Earlier chunk numbers
below refer to historical audit schedules.

SSHBoss distributes applications. The intended next step is a reviewed, tracked
workspace Cargo.lock and locked dependency resolution for tests and release
builds, not an independently floating graph on every platform. No lockfile is
fabricated in this change: Cargo/rustc are unavailable in the editing environment. Enabling --locked without a real generated lock
would break all builds without improving reproducibility.

## Implemented prerequisite

At the end of both Debian jobs, the Windows build and Android signed producer,
CI captures any generated root Cargo.lock, including after a later smoke failure.
`tools/record_cargo_resolution.py` copies its exact bytes and writes a manifest
containing SHA-256, GITHUB_SHA, run ID and cargo/rustc versions. Artifacts named
`cargo-resolution-<job>-<OS>` are retained for 14 days. Missing locks skip capture;
empty or unreadable locks and recorder failures fail the step. No dependency
resolver runs in the recorder and no input is modified. The record describes
that job's final observed graph, not every intermediate graph or an attestation.
An interrupted/cancelled runner may not upload anything. No secrets or environment
dumps are collected. Artifact availability is not a release acceptance gate.

## Adoption gate

1. Run the capture-enabled workflows through authorized dispatch or normal
   master policy. Download the exact run/job artifact with a real generated lock
   and verify its SHA-256 against resolution.json and its commit/run identity.
2. Review the graph and all dependency sources, supported Rust version, platform
   packages, licenses and security updates. Compare Linux, Windows and Android
   resolutions. Generate/reconcile a single workspace lock using the supported
   Cargo toolchain; do not merge platform files by hand or assume identical
   version strings establish identical source content.
3. Commit the reviewed root lock. Verify `cargo metadata --locked` and full
   desktop and Android builds from clean checkouts with empty caches as needed.
   Apply --locked to direct Cargo commands and the supported Tauri build path;
   test actual argument propagation rather than assuming an environment flag.
   Release/test jobs must fail on lock drift, not regenerate an accepted graph.
4. Update the Android workflow's existing no-tracked-lock diagnostic commentary
   only when lock adoption actually lands. Pinning the graph is not Android
   runtime acceptance; see runtime-acceptance-acfb38c.md for baseline results.
5. Add explicit dependency-update review and regenerate/test the lock through
   Cargo for updates. Preserve compiler/SDK/NDK/Node/Java/Gradle versions and
   build inputs for each release; floating stable compilers remain a separate
   reproducibility limitation.

## Binary reproducibility acceptance (not performed)

Use two isolated clean builds of the same commit, lock and pinned toolchains,
with SOURCE_DATE_EPOCH and paths/environment documented. Compare hashes of
unsigned payloads first, then explain any differences with file-level evidence.
Signing timestamps, APK signatures, packaging metadata and platform toolchains
must be accounted for separately; equal lock hashes do not prove equal binaries.
Record exact commands, input identities and output hashes, not only build success.
No reproducible-build or supply-chain certification is claimed by this increment.

## Chunk 3 follow-up after 5e574c1

`tools/review_cargo_resolutions.py` (Python 3.11+) verifies downloaded resolution
bytes against schema, SHA-256, independently supplied commit/run and tool
identities. It compares package name/version/source identities, checksums and
dependency edges, rejecting duplicate package identities. It never resolves,
copies to the root lock or modifies an input. Exit 0 means equal package graphs,
1 reports differences, 2 refuses invalid inputs. Equality is not approval:
Cargo must still validate the full lock, including any metadata outside the
compared package graph, and reviewers must audit dependencies and toolchains.
Manifest hashes are integrity checks, not cryptographic attestations; choose
trusted run/artifact identities independently.

Baseline artifacts discovered through the GitHub API:

| Platform | Run | Artifact ID | Name |
| --- | --- | --- | --- |
| Linux | 47275172476 | 15813460762 | cargo-resolution-test-Linux |
| Windows | 47275172550 | 15813511082 | cargo-resolution-build-Windows |
| Android host | 47275172488 | 15813326143 | cargo-resolution-build-Linux |

All were unexpired when inspected. Downloads via `gh run download` failed at
redirected blob storage (EOF under this environment's outbound host restrictions).
No lock bytes were obtained or reviewed; no tracked lock/--locked adoption is
claimed. An authorized environment with artifact access can download each into
separate directories and run:

```sh
python3 tools/review_cargo_resolutions.py \
  --commit 5e574c103b4226d457174cfd4bbab13d634f8819 \
  --input linux /path/to/linux 47275172476 \
  --input windows /path/to/windows 47275172550 \
  --input android /path/to/android 47275172488 > resolution-review.json
```

Treat the JSON as a review aid, not a merge gate or a certification. Follow the
adoption and clean-build acceptance above before enforcing locked builds.


## Chunk 4 after acfb38c: adoption status and source-review checks

A fresh artifact inventory found the following real generated-resolution
artifacts on successful baseline jobs:

| Platform/job | Run | Artifact ID | Name |
| --- | --- | --- | --- |
| Linux suites | 47295427830 | 15824410366 | cargo-resolution-test-Linux |
| Linux packaging | 47295427830 | 15822553408 | cargo-resolution-build-Linux |
| Windows | 47295427770 | 15822612270 | cargo-resolution-build-Windows |
| Android producer host | 47295427697 | 15824188078 | cargo-resolution-build-Linux |

They were unexpired at inspection. A download attempt for the Linux-suite
artifact failed at the redirected blob-storage host (EOF under this environment's
outbound restrictions). The other three were inventoried, not downloaded. No
artifact bytes/lock graphs have been inspected here. Cargo/rustc are absent.
Adoption remains blocked; no root Cargo.lock or --locked enforcement is added.
Do not use the old baseline's artifact identity to validate this changed branch.

The offline review tool now also:

- Requires ordinary non-symlink inputs, bounds lock/manifest bytes, and refuses
  reuse of the same resolved artifact directory as different platform inputs.
- Requires canonical registry SHA-256 checksum fields and full Git commit pins;
  refuses unknown source kinds, unsupported source URLs and credential-bearing
  source URLs rather than copying their values into review output.
- Resolves dependency references against package name/version/source identities,
  refusing malformed, duplicate, dangling or ambiguous references.
- Distinguishes package-graph equality from exact lock-byte and compiler/tool
  version equality. The exit status still means graph equality (0), differences
  (1) or refused input (2), never adoption approval.
- Emits a per-platform source-review inventory with explicit remaining manual
  reviews for workspace/path packages, registry crates and Git revisions, and
  flags insecure/local transport. It always records adoption_approved=false.

These are bounded offline consistency checks, **not** a complete Cargo parser,
authenticity attestation, checksum verification against downloaded crate bytes,
license/vulnerability audit, MSRV test or reproducibility certificate. Different
artifact directories do not prove independent builds; independently select and
verify the actual job/run identities. Registry presence and a well-formed Git
pin are not approval of the code. Full source values in accepted reports may
identify private repositories; keep those reports in the appropriate private
review channel. Raw secrets must not be embedded in source URLs.

On an authorized machine with artifact access, download into distinct directories:

```sh
gh run download 47295427830 -n cargo-resolution-test-Linux -D /path/to/linux
gh run download 47295427770 -n cargo-resolution-build-Windows -D /path/to/windows
gh run download 47295427697 -n cargo-resolution-build-Linux -D /path/to/android
python3 tools/review_cargo_resolutions.py \
  --commit acfb38cb24223a89fa5289f13f738d0315136242 \
  --input linux /path/to/linux 47295427830 \
  --input windows /path/to/windows 47295427770 \
  --input android /path/to/android 47295427697 > resolution-review.json
```

Stop on errors or differences and investigate them with Cargo. Even an equal
report requires the source/license/security/platform review and clean locked
builds specified above. Re-resolve/reconcile against the final changed branch's
Cargo manifests before committing its root lock; never hand-merge lock packages
or copy an unreviewed baseline graph as if tested on this branch.
