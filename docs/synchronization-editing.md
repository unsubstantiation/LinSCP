# Synchronization and editing evidence

Synchronization rejects unsafe names returned by remote listings and granted-folder providers before building paths, as well as non-UTF-8 local names. On Windows it also rejects reserved device names, several aliasing or invalid characters, and case-colliding paths; colon-bearing names are refused on all platforms. The case check is conservative and is not a complete model of all Windows filesystem aliases. The keep-up-to-date watcher retains events received while its initial synchronization is running, instead of discarding them before the next wait. A deterministic host test injects a change during that first pass and requires another pass before the long polling interval.

Remote editor, external-editor staging and content search downloads enforce their byte limits while streaming, even if server metadata understates a file's size. Search rejects unsafe remote and granted-provider listing names. Local searches read from files with a per-file bound; failed and oversized reads are charged to the search budget. Granted-folder searches still read entire documents through the provider bridge, which has a separate, larger document limit. The browser can retry an undecodable file using an explicitly selected encoding without replacing the currently open editor; backend encoding names are matched case-insensitively. Invalid sequences and unrepresentable output remain errors, and binary detection is heuristic.

Linux and Windows mock-session regressions for the watcher, bounded reads, listing validation and partial remote-delete reporting passed in [CI run 46115208371](https://github.com/unsubstantiation/SSHBoss/actions/runs/46115208371). The browser retry and lowercase-encoding tests pass in the jsdom UI suite on Linux. Follow-up CI at [run 46115520925](https://github.com/unsubstantiation/SSHBoss/actions/runs/46115520925) covers the subsequent validation-order adjustment.

The Linux service test `live_webdav_sync_encoding_and_interrupted_delete` ran against an isolated loopback WebDAV server in [CI run 46118176504](https://github.com/unsubstantiation/SSHBoss/actions/runs/46118176504): a nested one-way upload, Windows-1252 and BOM-bearing UTF-16LE read/search/save, binary and unrepresentable-output refusal, and a TCP connection deliberately dropped on the second child deletion. The response reported the partial failure and the test inspected the surviving tree. This is one controlled server and does not prove behavior of other implementations. A [packaged Android emulator run](https://github.com/unsubstantiation/SSHBoss/actions/runs/46117216549) also exercised Windows-1252 remote editing/search and the interrupted deletion through WebView IPC against that fixture; it did not exercise the retry dialog itself.

Recursive remote deletion is not transactional: a connection failure may leave a partially deleted tree. The response identifies failed top-level items and warns that a tree may be partial; inspect the server before retrying.

The built-in remote editor reads WebDAV and S3 objects using a strong ETag and a conditional GET, then saves existing objects using `If-Match`; a missing, weak or unusable validator is refused. A Save As collision is confirmed against the destination's own ETag, not the source's. New files use exclusive creation, without an overwriting fallback. FTP/SFTP and other protocols lacking conditional replacement may be read, but existing remote files cannot be replaced by the editor: save to a new name instead. A successful built-in remote save requires a reload before another save; a separate HEAD after the write cannot safely identify the editor's version. Encodings, BOM and line endings are handled before upload; permissions are passed where the protocol supports them.

Remote external editors also require WebDAV/S3 conditional reads and writes. After an upload they fetch an ETag and conditionally re-read that version and compare its bytes before adopting a new ETag. If verification fails, preserve the staged copy and inspect the remote destination. An active remote external editor must be closed before its tab or vault can be closed; close failures retain its staged file unless the user explicitly discards it. Explicit cleanup, application crashes, or external tools can still remove or change staging. The local staging directory is plaintext and must be trusted.

Linux full service tests and targeted live-loopback WebDAV and S3 editor tests passed in [CI run 46331259364](https://github.com/unsubstantiation/SSHBoss/actions/runs/46331259364); the shared GUI suite also passed locally. The controlled WebDAV fixture covers encoded text and interrupted recursive deletion. Mock tests cover stale destination validators, missing/weak validators, unsupported conditions, equal-timestamp recreation and creation races. This is not a Windows, third-party server or physical-device test.

These protections rely on servers enforcing the preconditions and returning accurate validators; an uncooperative server can ignore a conditional write, and ETags can be reused or identify equal bytes rather than unique object generations. Lost replies may mean the write succeeded, and even a failed exclusive create can leave a partial file. Local, provider and external file-system races are not made atomic by remote ETags. Watcher behavior on other providers and physical devices, broader live-server encoding compatibility and real power-loss outcomes remain unverified.

The Linux and Windows host regressions, including the Windows case-alias refusal, oversized-search budgets and malicious provider listings, passed in [CI run 46119128236](https://github.com/unsubstantiation/SSHBoss/actions/runs/46119128236). That run also passed the engine mock-SFTP suite and the service suite excluding live cases. That earlier Android run used commit `11ed4b0`, before the final local/provider search-budget changes. The packaged Android emulator smoke was rerun with the later code in [final review 46124619130](https://github.com/unsubstantiation/SSHBoss/actions/runs/46124619130), including its remote editing/search and SAF synchronization scenarios; its script does not specifically test every oversized or underreported provider search-budget edge, which remains host-tested only.

On a failed or cancelled synchronization, the queue reports that some file
operations may already have completed. It attempts to save the updated
baseline; if that save also fails, the task is reported as failed and includes
both errors. Inspect both sides and the baseline before retrying. This does not
make synchronization or its baseline a transaction: an interruption or crash
can still leave partial work or stale state.

The queue safety regression tests for this reporting change passed on Linux in
[CI run 46130419500](https://github.com/unsubstantiation/SSHBoss/actions/runs/46130419500).
They exercise the reporting helper and a failed baseline write, not a full
interrupted end-to-end synchronization or a physical device.

A granted folder can lose its permission while a synchronization is in flight,
and the withdrawal has to fail every call. A revoked grant that answered with an
empty listing or a zero size would read to a mirror run as a folder the user
cleared out, and the run would delete the other side to match; the grant also
leaves the roots the app offers, and a preview over it refuses naming the loss
and plans nothing. Host fixtures pin both, against a model of the provider
contract in `crates/sshboss-platform/src/android.rs` rather than against a
provider, so no `DocumentsProvider`'s own behaviour on revocation is confirmed.

Timestamps are optional in the same way. `DocumentsContract` guarantees no
`LAST_MODIFIED`, a granted document can never be given the remote's time because
setting one on a SAF document is refused, and a host that answers no `MDTM` and
lists no modification times reports none the other way round. An unreported
timestamp is therefore not the epoch: the bidirectional planner applies the time
criterion only when both sides report one, which is what the one-way comparison
already did. Reading `0` as 1970 made a first bidirectional run download over
whatever an undated granted folder held, and re-upload everything to an undated
host on every run that had no baseline to settle against, since no write it
could perform would ever make the two timestamps agree. What the rule costs is
pinned too: a change nobody can date is invisible to a time-only bidirectional
plan even when the sizes plainly differ, so the size or checksum criterion is
what has to be enabled to see it, and with no previous synchronization to
attribute a difference to either side the pair is reported as the conflict it is
rather than resolved by an unknown.
