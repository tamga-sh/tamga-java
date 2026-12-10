# Conformance vectors

`ml_dsa_vectors.json`, `offline-proof-v3.json` and `response-signature.json` are copied verbatim,
and must never be regenerated from this repository, from `tamga-api/tests/fixtures/` (ML-DSA-87
signing migration, branch `feat/p384-signing-migration` at commit `908f22c`). They were produced
by `tamga-api/tests/fixtures/generate_ml_dsa_vectors.py` with Python `cryptography`, an
implementation independent of both the server (aws-lc) and this SDK (BouncyCastle).

ML-DSA signing is randomised (hedged), so these are **verify-only** vectors: assert that each
signature verifies (or is refused for the stated reason), never that a re-generated signature
equals a committed one.

- `ml_dsa_vectors.json` (version 3): the key (SPKI DER, PKCS#8 seed, `kid`), the four FIPS 204
  context strings, one licence file (plain and encrypted), one machine file, one offline proof, one
  signed validation response, and the `wrong_context` set of certificates every verifier must
  reject.
- `offline-proof-v3.json`: the `v3.` offline-proof cases.
- `response-signature.json` (version 4): the signed-validation-response cases, with the signature
  in the `meta.signed` body envelope.

`../machine-file-fixtures/` holds `.machine` files minted by the server's own encoder
(`cargo run --example gen_machine_file_fixtures` in `tamga-api` at `ac015d9`; `machine_file.rs` and
the example are unchanged at `908f22c`), which self-checks them and writes `manifest.json`.
