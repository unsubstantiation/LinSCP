# Local automation channel

SSHBoss ships as one native application: there is no CLI, and `crates/sshboss-cli`
is not a workspace member — `tools/tests/test_gui_distribution.py` asserts that.
Automation therefore attaches to the **running window**, not to a second
executable.

## What exists

While the primary window holds the configuration lock, it publishes an
authenticated loopback endpoint:

- `<config dir>/.instance-ipc` holds `"<loopback addr> <64-hex token>"`,
  written owner-only (`0600`) and removed when that window exits;
- the listener is bound to `127.0.0.1`, serves one request per connection, and
  compares the token in constant time;
- reads are capped at the wire size of a 1 MiB envelope and time out after 5s;
  writes time out after 30s.

This is the same channel that already carried "a second launch activates the
first". It gained one command; it did not gain a second transport.

## Protocol

```
REQUEST <token> <base64(utf8 envelope)>\n
```

The envelope is exactly what the page sends to the service:

```json
{"method": "GET", "path": "/api/status", "body": null}
```

Replies:

| Reply | Meaning |
|---|---|
| `OK <status> <base64(utf8 payload)>\n` | dispatched; `<status>` is the HTTP-shaped status the route returned. Status and payload share this one line - there is no second line, and a client that reads one hangs until timeout |
| `ERR bad-envelope\n` | the token was right and the envelope could not be decoded |
| `ERR unsupported\n` | this build has no automation handler |
| *(no reply, connection closed)* | the token was wrong — deliberately indistinguishable from an absent channel, so a process that cannot read the endpoint file learns nothing |

The payload is the same `{status, payload}` object the page receives, so a
client parses one shape for successes and refusals alike.

## What it can and cannot reach

`CommanderService::dispatch_automation` is the gate:

- method must be `GET` or `POST`; the path must start with `/api/`;
- an envelope over 1 MiB is refused by size, before it is parsed;
- anything else is dispatched through the **same** dispatcher the window calls.

There are two dispatchers, and which one a host uses decides what the channel can
carry. `CommanderService::dispatch` answers the local and file-backed routes;
`dispatch_async` answers those and the ones that need a live session - opening a
tab, listing a remote directory, reading and saving a remote file, queueing a
transfer, the monitor sample. A host wired only to the synchronous half therefore
reaches configuration and refuses a session route with the route's own answer
("Remote listing requires connected session") even when a session is connected.
`dispatch_automation_async` is the other half: the same envelope, the same
guards, dispatched where the page's own requests go. The desktop host waits on it
from the channel's thread, so the packaged window's channel carries a session;
run 47524417743 was still on the synchronous half.

So the channel adds reach, not privilege. Every guard a route already carries —
vault lock, scope binding, overwrite confirmation, granted-folder refusals —
applies unchanged, and a route that withholds a stored secret from the page
(`has_s3_session_token` instead of the token) withholds it here too. What it
cannot do is reach a non-API path, run a shell, or act while the application is
not running.

## Threat model

The token lives in a `0600` file in the user's configuration directory, so any
process running as that user can read it. That is the same exposure the vault
already has (see `docs/incomplete-feature-audit-9ad7bfc.md` §2.6): automation is
a same-user facility, not a privilege boundary, and the channel is closed as soon
as the window exits. A process that cannot read the file cannot use the channel
and cannot tell whether it is there.

## Using it

- `automation/SSHBoss.Automation.psm1` — `Invoke-SshBossRequest -ConfigDir … -Method GET -Path /api/status`
- `automation/SshbossAutomationClient.cs` — `AutomationClient.Send(configDir, "GET", "/api/status")`

Both are wrappers over the three steps above; neither needs a build of this
repository. Both are **unexecuted**: this workspace has neither `pwsh` nor
`dotnet`. The transport is covered by cases in `crates/sshboss-platform`
(`automation_requests_round_trip_and_refuse_a_wrong_token`,
`a_server_without_a_handler_reports_unsupported_instead_of_dropping`,
`an_unreadable_envelope_never_reaches_the_handler`) and the reachability rules by
`automation_envelopes_reach_the_local_api_and_nothing_else` in
`crates/sshboss-service`.

## How it is exercised

`tools/windows_automation_smoke.ps1` runs in the Windows workflow after the
packaged executable is built. It launches that executable into a disposable
configuration directory, waits for `.instance-ipc`, and then:

- calls `/api/status` through `automation/SSHBoss.Automation.psm1`, and asserts
  that the module refuses a path outside `/api/` before opening a socket;
- copies `automation/SshbossAutomationClient.cs` into a throwaway `net8.0`
  console project, builds it with warnings as errors, and runs it against the
  same route.

Both files are copied unmodified; the harness adds only the caller. A failing
step fails the Windows job, so the run is the evidence the ledger rows cite.

It first ran on master `5aadf51` (Windows run 47466723414): both clients read
`/api/status`, the module refused a path outside `/api/`, and the .NET file
compiled with warnings as errors.

The harness now also proves the envelope rather than only the connection: it sets
the vault up through the module with a `POST` (`/api/vault/unlock`, which is why
the window is started with an empty configuration directory) and the .NET client
reads `/api/vault/status` and has to see `unlocked`.

That revision failed twice, and the second failure named its cause. Windows run
`47480044437` at `add6ce9` got as far as the module's `/api/status` read and then
exited 1 with nothing more in the annotation; the harness was taught to format
every refusal as the service's own status and payload, to retry only a
`busy`/`try again` answer against a deadline, and to say which line of the .NET
program to read when it exits non-zero.

Run `47524417743` at `233d77d` then failed one step later, after the `/api/status`
notice, and the answer was in the harness rather than in the service: the write
asserted `$setup.Payload.success`. The channel's payload is the `{status,
payload}` object the page receives - the shape this document describes two
sections above - so `success` is one level down, and the assertion read a `$null`
that it reported as a refusal of a `200`. `Get-ServicePayload` now unwraps the
envelope in one named place, refuses a reply that has no payload member, and the
`POST` and the status read go through it. The .NET half had been tolerant of either
shape, which is why only one of the two clients failed; it now requires the
documented member and prints the envelope verbatim when it is absent, so a
protocol change is reported as one instead of as a vault in an unexpected state.

Either way it is one platform and no session, so the ledger rows stay partial
until a session-backed route has gone through both clients.

The contract that revision depends on was read rather than run, because there is
no PowerShell here: `handle_vault_unlock` takes `password`, zeroizes it, and
answers `{success: true}`; `handle_vault_status` answers `{success: true, vault:
"setup_required" | "locked" | "unlocked"}` flat rather than nested, and the .NET
program accepts either shape. The service's own cases dispatch that route with
that body on a fresh configuration root and assert 200, so the harness is using
a contract the suite already pins. What no reader can settle is whether the
packaged window answers it in its first seconds of life - that is the run's job,
and the second half of it is still unobserved.
`tools/tests/test_automation_wrappers.py` holds the wiring in place: it fails if
the workflow stops calling the harness, if the harness stops naming either
client, or if the clients lose the guards (API-only paths, GET/POST, loopback,
1 MiB cap) this document describes.

## Named actions

A script writes names, not routes. `crates/sshboss-service/src/automation_script.rs`
holds the vocabulary - one action per line, then `key=value` arguments - and
`POST /api/automation/run` takes `{"script": "..."}` or `{"lines": [...]}`,
parses the whole script, and dispatches each line through the same `dispatch_async`
the page's own requests go through:

```json
{"lines": [
  "open-tab session='{\"protocol\":\"dav\",\"host\":\"127.0.0.1\",\"port\":8080}'",
  "list-remote tab=7 path=/photos",
  "transfers"
]}
```

A `GET` action turns its arguments into the query string, so `path='/a b'` arrives
as `path=%2Fa%20b` (quote a value with spaces in it - unquoted, the tokenizer
splits it and the second half is refused as not being `key=value`); a `POST` action turns them into the JSON body. `true`,
`false` and `null` are those values, an integer is a number, a value that starts
with `{` or `[` is passed through as JSON (single-quote it so its own quotes
survive), and anything else is a string - so `path=007` is a path, not a number.
A line whose action is unknown, whose token is not `key=value`, whose argument is
repeated, or which sends an object to a `GET`, is refused with the line number
before anything runs; a line whose route refuses stops the script, and the answer
names the line that refused in `stopped_at`. Comments (`#`) and blank lines are
skipped, and a script is capped at 64 lines.

| Action | Method | Route | What the window calls it |
| --- | --- | --- | --- |
| `status` | `GET` | `/api/status` | the window's own health answer, with no session required |
| `sessions` | `GET` | `/api/sessions` | the stored sessions the site manager lists |
| `hostkeys` | `GET` | `/api/hostkeys` | the cached host keys and their fingerprints |
| `list-local` | `GET` | `/api/local/list` | one local directory, as a panel draws it |
| `list-remote` | `GET` | `/api/remote/list` | one remote directory through an open tab |
| `open-tab` | `POST` | `/api/tabs/open` | Open, with the site or URL the tab is for |
| `close-tab` | `POST` | `/api/tabs/close` | closing a tab, which also cancels a dial it is still making |
| `transfers` | `GET` | `/api/transfers` | the transfer queue the bottom panel polls |
| `queue-pause` | `POST` | `/api/queue/pause` | Pause on the queue |
| `queue-resume` | `POST` | `/api/queue/resume` | Continue on the queue |
| `queue-clear` | `POST` | `/api/queue/clear` | clearing finished transfers |
| `logs` | `GET` | `/api/logs` | the Logs panel |
| `vault-status` | `GET` | `/api/vault/status` | whether the vault is `setup_required`, `locked` or `unlocked` |
| `vault-unlock` | `POST` | `/api/vault/unlock` | the password prompt, which also sets the vault up when there is none |
| `vault-lock` | `POST` | `/api/vault/lock` | Lock now |
| `pending-shares` | `GET` | `/api/shell/pending` | the hand-off a file manager or an Android share staged |

`tools/tests/test_automation_actions.py` keeps the table and the resolver the
same list in both directions: a name documented but not resolvable, a name
resolvable but undocumented, or a route the service has stopped dispatching fails
the check. What the vocabulary deliberately does not have is variables,
conditionals, loops, includes or piping - a script is a sequence of requests, and
a name that is not on this list cannot be invented into one. There is no
standalone interpreter binary either: a script runs through the API of the
instance it is talking to.

A name is a convenience for a script author; the channel's guarantees are the
route's. Every guard the page meets applies unchanged, because it is the same
dispatcher - a route that withholds something from the page withholds it here
too - and the `1 MiB` envelope cap, the API-only path rule and the 64-line cap
are the channel's own additions. Naming an action adds reach, not privilege: the
runner parses a line into an ordinary request and hands it to `dispatch_async`,
so it cannot express anything a page could not.
