# S3 folder-marker creation

S3 folders are prefixes, not filesystem directories. Creating a folder checks
for an existing object or prefix and then publishes an empty object at the
trailing-slash key, for example `folder/`.

## Publication contract

Marker publication sends a signed `If-None-Match: *`. On a server that honors S3
conditional writes, a marker created by another writer after the existence
check is not overwritten: HTTP 412 (precondition failed) or 409 (conflicting
operation) is reported as a conflict. There is no unconditional fallback, retry
or path-based deletion. Only HTTP 200 confirms marker creation. A transport
failure or other unconfirmed result must not be interpreted as proof that the
marker was never published; inspect the destination before retrying.

This protects **only the exact marker object key**. It cannot atomically reserve
the distinct slashless `folder` object, prevent a concurrent `folder/child`, or
lock a prefix against later writers. Providers must honor the precondition;
this is not protection against a server that ignores it. Bucket creation uses
the separate S3 CreateBucket operation, not marker conditional-write semantics.

Preflight errors fail closed: denied object HEAD or prefix listing does not
prove absence. Prefix responses must be readable, safe XML with a
`ListBucketResult` root; an error document returned as HTTP 200 is not absence.
Bucket creation proceeds past HEAD only on 404, not on authorization or other
errors. These checks are advisory; they do not replace the write precondition.

## Tests and validation status

`crates/sshboss-proto/tests/webdav_and_s3.rs` adds three async tests:

- `s3_mkdir_marker_race_preserves_concurrent_content_and_metadata`: inserts a
  competing marker at PUT time after absent HEAD/list results, enforces the
  precondition and checks the original bytes and metadata survive. Checks that
  the condition is signed and only one PUT is attempted.
- `s3_mkdir_marker_absent_succeeds_and_present_refuses_without_writing`:
  empty-marker success and existing-prefix refusal without publication.
- `s3_mkdir_denials_and_conditional_conflicts_fail_closed`: denied HEAD, listing,
  PUT and bucket HEAD; 409; malformed listing and HTTP-200 error document.

These tests use the existing loopback HTTPS fixture infrastructure. They have
**not been compiled or executed in this workspace**, where Cargo is unavailable.
Static parity, repository hygiene, CI-test inventory and whitespace checks pass;
that does not establish runtime correctness or real-provider interoperability.
Run the regression tests in a Rust-enabled environment with:

```sh
cargo test -p sshboss-proto --test webdav_and_s3 s3_mkdir_ -- --nocapture
```

The deterministic race test should fail against the former unconditional PUT
implementation; that red/green execution still needs CI. No AWS or third-party
S3 acceptance result is claimed.
