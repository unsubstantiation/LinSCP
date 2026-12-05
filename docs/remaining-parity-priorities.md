# Localization, XML and SCP: product-priority assessment

This is an engineering recommendation for the current GUI-only product, not a
claim of full upstream parity or a commitment to ship every upstream feature.
The retired command-line executable, .NET assembly and PowerShell interfaces
are not shipped. See [the ledger](remaining-parity-plan.md) for open criteria.

## Languages

The shipped English, Spanish, German and French catalogs are the current
supported set. Adding another language is worthwhile when there is a target
user community, a maintained terminology/style review and capacity to review
security warnings and future changes. No demand or reviewer evidence in this
repository establishes which language should come next. Do not fill catalogs
with unreviewed machine translations or English placeholders simply to raise a
parity count.

A new locale currently needs both source catalog domains, regeneration,
registration in Rust's explicit `include_str!` list, UI selection tests and
human review. There are 1,772 English GUI keys and 459 legacy/engine CLI keys
at this assessment; these totals change as the product changes. The GUI has a
singular/other interface and Rust has hand-coded singular rules. Languages
requiring additional CLDR plural categories need a plural-model change, not
just another JSON file. Check RTL layout, input methods, font coverage,
confirmation prompts and rendered security messages as applicable. Catalog and
placeholder tests are not evidence of translation quality or complete coverage
of dynamic server/OS errors. Protocol data, filenames and diagnostics must not
be translated blindly.

## XML compatibility

The GUI offers an optional XML action log; this is the supported surface, not a
shipped `-xmllog` command-line interface. A project-authored XSD, based on the
pinned upstream emitter, and sample fixtures check a documented subset. Linux
CI checks generated engine and real loopback WebDAV upload/download output
against that XSD; the GUI service has separate interleaved queue/direct-action
coverage. The Linux and Windows focused tests and Linux schema validation,
including the loopback WebDAV test after this change, passed in [branch run
46123944392](https://github.com/unsubstantiation/SSHBoss/actions/runs/46123944392).
The schema is this project's own (`urn:sshboss:session:1.0`), so this is not
certification against a foreign schema or a consumer built for another program,
and it does not cover all protocols or operation types. Different
operations and failure cases still need live tests. Logs can include paths and
other sensitive operational data; recognized secret redaction is not a general
secret detector. Enabling explicitly sensitive text logging has different
privacy behavior.

GUI queue and direct action appends use a shared in-process lock per complete
record; a transfer does not hold the lock while awaiting the network. A clear
may be followed by later records from an active task. Logging stays best-effort
in the one sense that matters to the operation: a record that cannot be written
never fails the operation it describes, because the operation is what the user
asked for and the log is not. It is no longer silent about it. The logger keeps
the first reason a record was dropped - a header that would not write,
a shared log that would not reopen, a lock left poisoned, a text log it could
not open, append to, rotate or make private - censored through the same two
passes as every other diagnostic, and the service reports it once per configured
log path in the application log the page reads; a queue task's reason is drained
when the page lists transfers, because the queue has no log of its own. Later
failures are not reported separately: they are consequences of the first. A
nonempty file without the expected closing tag is preserved and later appends
are refused, but the tail check does not validate the whole existing document. A
crash or I/O failure can still leave an incomplete log, and a process that dies
between an operation and its record leaves no reason anywhere; external writers,
other processes and malicious path replacement are not synchronized by this
lock. The preview returns at most the last 512 KiB; its tail may not itself be a
well-formed XML document. Do not use the log as a transactional or tamper-proof
audit trail: the account that owns the file, and any administrator, can edit,
truncate or redirect it - including by changing the preference that names the
path - and nothing in the format records that this happened.

## Recursive SCP wire format

Single-file SCP uses remote `scp -f`/`scp -t` over SSH. The engine can walk a
tree and transfer files individually; it does not send or consume recursive
`D`/`E` directory streams. This is not equivalent to proving that every GUI
operation permits SCP directory transfers: the GUI enforces additional
no-clobber, move and protocol-specific safety rules. Resumption is unsupported.
Existing tests use a mock SSH/SCP server; the historical CLI-dependent live
suite is not evidence for this GUI-only distribution.

Recommendation: defer recursive wire parity until an interoperability or
performance need is demonstrated. A safe implementation needs an explicit
contract for untrusted server record names and directory nesting, depth and
size limits, symlink behavior, exact-size framing, timestamps, destination
containment and no-overwrite guarantees, cancellation, partial-tree cleanup,
and ambiguous disconnects. Test malicious records and failure at every stage
plus live OpenSSH behavior on supported platforms. The shared tree walker is
not a transactional snapshot, and a recursive SCP stream would not provide one.
Do not loosen existing GUI safety refusals merely to implement `D`/`E` records.
