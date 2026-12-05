# Disposable PPK interoperability fixtures

Four PuTTYgen files (PuTTY source mirror commit
`503d6139d5e1a7c727343e7c06c39778f18dfb25`), v2 and v3, each unencrypted and
encrypted, all holding the same **publicly known, test-only Ed25519 private
key**: never use them for authentication or trust them in any real system.
Passphrase of the encrypted two: `test-only-passphrase`; v3 derives it with
Argon2id at `Argon2-Memory: 64`, `Argon2-Passes: 2`, `Argon2-Parallelism: 1` —
deliberately low for fast tests; real keys need much stronger. Read by ppk and
tunnel tests in `crates/sshboss-crypto`/`-proto` and by
`tools/tests/test_ppk_fixture_format.py`. The key material and the encrypted private blobs are PuTTYgen's; the comment line and the `Private-MAC` line were rewritten when the program was renamed, because the MAC covers the comment. Each MAC was recomputed from the same passphrase and checked by reproducing the original four values first.
