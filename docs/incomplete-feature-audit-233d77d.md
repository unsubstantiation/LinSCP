# Incomplete features after `233d77d`, and the chunks that finish them

Baseline: `233d77dfcc98ca1221e8b023c18990b323f2177e` (PR #203). Master at that
commit runs five workflows: Debian, X2Go and backup portability are green;
**Windows** and **Android** are red, and both were red before the rebrand, so
neither is a regression this audit introduced. The two reasons are recorded in
[the automation channel](automation-channel.md) and
[transfer safety](transfer-safety.md); the fixes are in PR #204.

This document is the audit the task asked for: what is still incomplete, sorted
into chunks by priority, then the order the chunks are worked in. It is not a
restatement of [the parity ledger](upstream-parity.json) - it cites the rows
whose gaps are *development* work rather than *validation* the workspace cannot
perform, and it says which is which, because that distinction decides whether a
chunk can finish here.

## What the ledger says the state is

`docs/upstream-parity.json` holds 119 capability rows at this commit: 73
`verified`, 43 `partial`, 3 `missing`. The three `missing` rows are recorded
exclusions, not debt - a separate-core launcher under a prefix, prefix lookup,
and a foreign-namespace action log all have "no restoration planned" as their
acceptance, and each says why in its gap.

Of the 43 `partial` rows, the great majority are partial for a reason no change
in this workspace can settle: a real DocumentsProvider on a physical phone, a
live third-party WebDAV/SFTP/S3 endpoint, a production KDC, a Windows desktop
someone drags into, an older `.deb` that does not exist yet, independent
security review. Those rows are already written to say so, and repeating "needs
a real server" as a chunk would be a list of things that cannot be done here.

What remains is the smaller set where **code is missing, unwired, or cannot be
observed on a platform that is already in CI**. Those are the chunks below.

## The chunks, in priority order

Priority is: a red or unproven platform pipeline first, then features whose
absence leaves a whole area without a caller, then coverage that a CI job could
already be producing and is not, then design decisions that are cheap to take
now and expensive later.

### P0 - Chunk 1: a session-backed route through both automation clients

Rows: `automation.dotnet`, `automation.powershell`, `automation.xml-action-log`
(the last only in that its samples come from routes a session must carry).

The harness proves the envelope and the vault, both of which are configuration
routes. Nothing proves the channel carries a *session*: a route that needs an
open tab, a remote listing or a queued transfer is unexercised through the
clients that ship. A loopback WebDAV fixture already exists
(`source/linux/tests/TestDavServer.py`, standard library only, prints `READY
<port>`), and the Windows job already has Python, so the missing piece is a
second harness that starts that fixture and opens, lists, saves, reads,
transfers and closes through the module, with the .NET client reading the state
the module produced.

Cannot prove: a third-party server, or a provider. Those stay in the rows' gaps.

### P0 - Chunk 2: a command layer above the routes

Rows: `automation.command-interpreter`, `automation.literal-gui-command`.

The channel dispatches envelopes; there is no vocabulary above it. A script must
know the route, the method and the body shape, and nothing resolves a name at
run time - the sixteen actions documented in
[the automation channel](automation-channel.md) are a table pinned by
`tools/tests/test_automation_actions.py`, not an interpreter. This is the one
gap in the automation area that is missing *code* rather than missing evidence:
a parser for one line of a script, a registry from action name to the envelope
it builds, refusals that name what a line got wrong, and a route that runs the
lines through the same `dispatch` the window uses, so the channel keeps adding
reach rather than privilege.

Cannot prove: that an outside script author finds the vocabulary natural.

### P1 - Chunk 3: a real proxy in front of a real session

Rows: `sessions.proxy-settings`, `security.proxy-isolation`.

Isolation is asserted at the dialer; what no case produces is a session carried
through a real SOCKS5 and a real HTTP CONNECT proxy with a wrong credential
refused end to end. A stdlib-only proxy fixture with both listeners, plus a
service case that opens, lists and closes through it, closes the gap without a
retired binary.

Cannot prove: interoperability with a third-party proxy implementation.

### P1 - Chunk 4: a real shell behind the terminal bridge

Row: `platform.terminal-and-console`.

The screen model, the dispatch side and the renderer each have cases; nothing
drives a real shell end to end. A pty-hosted `/bin/sh` fed through the bridge,
asserting on the screen model's output, is the missing half and runs on Linux
CI as it stands.

Cannot prove: Windows console control events, or a remote interactive shell
through a real SSH server.

### P2 - Chunk 5: Windows evidence for local link creation

Row: `gui.local-symlink`.

Creation is `cfg(unix)` because Windows needs a privilege the suite cannot grant
itself - but the Windows job *does* create a directory symbolic link in its own
probe and read it back, so the runner can do it. The case should attempt
creation, assert the created link when the capability probe says it can, and
assert the refusal's exact wording when it cannot, so the row has Windows
evidence either way instead of none.

Cannot prove: a Windows user without developer mode still gets the same refusal
in a packaged build.

### P2 - Chunk 6: local child output capture

Row: `platform.posix-runtime-services`.

Local children are started, but their stdout/stderr are not captured under a
bound; the exec path is only covered against a mock SSH server. Bounded capture
with a truncation marker, and cases for both the bound and the ordinary path.

Cannot prove: Windows console control events, or a device's runtime behaviour.

### P2 - Chunk 7: the encoding cases off the shell double

Row: `editing.encoding-policy`.

Three end-to-end cases are `#[cfg(unix)]` only because their editor double is a
shell command. A Rust stand-in editor makes them platform-neutral, which turns
"unverified on Windows" into "verified on Windows" without new behaviour.

Cannot prove: a real editor's save semantics.

### P3 - Chunk 8: plural categories in the catalog API

Row: `locale.translations`.

The singular/other API cannot express every CLDR plural category, so a fifth
catalog could not be added honestly. Widening the API to `zero`/`one`/`two`/
`few`/`many`/`other` with a completeness check is a small, self-contained design
change; deciding it now is cheaper than discovering it while adding a language.

Cannot prove: translation quality for a language nobody here speaks, so no
catalog is added by this chunk.

## What the first merge settled

PR #204 (merge `d190f9f`) carried the two build fixes and chunks 1 and 2. Master's
runs at that commit:

| Workflow | Verdict |
| --- | --- |
| Windows build | **success** - first green Windows run since `5aadf51`, so the envelope is read where the payload is and the harness's vault write passes |
| Android build | **success** - first green Android run since `acfb38c`, so the emulator's pending-conflict case and the clean reinstall both hold |
| X2Go KDrive | success |
| Cross-OS backup portability | success |
| Debian build | the `Linux checks & unit tests` job passed; the `Debian package (.deb)` job died with "the hosted runner lost communication with the server", which names no step and was an infrastructure loss rather than a failing check. The previous commit's package built, and this merge changed no packaging input. |

## Where the chunks stand

| Chunk | State | Commit |
| --- | --- | --- |
| 1 - a session-backed route through both clients | **done** for the channel: the desktop host waits on `dispatch_automation_async`, and two service cases prove a session route and a whole round trip through it. The packaged harness still exercises configuration routes only, so "one wrapper execution against a session" stays in the rows' gaps. | `f558ca22` |
| 2 - a command layer above the routes | **done**: `automation_script` resolves sixteen names to requests, `POST /api/automation/run` parses a whole script before running it and stops at the first refusal, and the document and the resolver are checked against each other in both directions. | `d7ab59cf` |
| 3 - a real proxy in front of a real session | not started; the fixture and the service case it needs are described above. | |
| 4 - a real shell behind the terminal bridge | not started | |
| 5 - Windows evidence for local link creation | not started | |
| 6 - local child output capture | not started | |
| 7 - the encoding cases off the shell double | not started | |
| 8 - plural categories in the catalog API | not started | |

## Order and what each chunk leaves behind

Chunks are worked in the order above, one commit each, and each names the ledger
rows it changes and the runs that settle it. A chunk that cannot be finished in
this workspace is left at the point where the remaining work is a named external
dependency, with the row's gap updated to say exactly that - not promoted.
