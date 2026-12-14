# Provenance of the offline-activation vectors

- **Copied from:** `tests/fixtures/` in the tamga-api repository (module 21, offline activation),
  branch `feat/offline-activation-contract` at commit
  `c2fa94720af40891e6ac97e314a0f5057f932f56`, with `cp`, byte for byte. Do not edit them by hand
  and do not regenerate them from this repository.
- **Provisional:** the files are re-copied from the merged PR-A1 commit once it exists; this file and
  the hashes below are updated then (the contents are expected not to change).
- **Made by** `tests/fixtures/generate_ml_dsa_vectors.py` with Python `cryptography`, an
  implementation independent of the server (aws-lc) and of this SDK (BouncyCastle). ML-DSA signing
  is randomised, so they are **verify-only**: never assert that a signature this repository
  produces equals a committed one.
- **The vector key is public.** The private half of `offline-bundle-v1.json` is published next to
  it; that public key must never appear in a production key set.

| file | SHA-256 |
|---|---|
| `offline-request-v1.json` | `1cb9793433e4b3b94ab0297e28e149255a47914adb8817965d8926829d42ec14` |
| `offline-bundle-v1.json` | `20af33785c956817ba631df41f0096caaff156d09175b275692ed83139eb080f` |

`OfflineVectorProvenanceTest` recomputes both hashes on every build.
