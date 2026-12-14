# Provenance of the offline-activation vectors

- **Copied from:** `tests/fixtures/` in the tamga-api repository (module 21, offline activation),
  `main` at the merged PR-A1 commit `75d878416fa127e7bcaafadb7d57d39adb5365db`, with `cp`, byte
  for byte (the blobs at that commit were hashed and compared first). Do not edit them by hand and
  do not regenerate them from this repository. They are unchanged from the earlier copy (branch
  `feat/offline-activation-contract`, commit `c7fb0aeab97ae33968c0bc517ad54e3746cea048`): the
  SHA-256 values below did not move.
- **Made by** `tests/fixtures/generate_ml_dsa_vectors.py` with Python `cryptography`, an
  implementation independent of the server (aws-lc) and of this SDK (BouncyCastle). ML-DSA signing
  is randomised, so they are **verify-only**: never assert that a signature this repository
  produces equals a committed one.
- **The vector key is public.** The private half of `offline-bundle-v1.json` is published next to
  it; that public key must never appear in a production key set.

| file | SHA-256 |
|---|---|
| `offline-request-v1.json` | `1cb9793433e4b3b94ab0297e28e149255a47914adb8817965d8926829d42ec14` |
| `offline-bundle-v1.json` | `081d93ee528b37dbcfef91edf20422d23e9e36b64b640211acc18a6fa2643f6e` |

### `server-minted/`

Bundles and requests made by the server's own encoders (real encrypted licence and machine files,
a known licence key and fingerprint, and a manifest naming the request each answers and the
outcome an SDK must see). The API repository commits only the generator
(`examples/gen_offline_bundle_fixtures.rs`); these files are the output the Rust SDK vendored,
copied with `cp` from `tests/fixtures/offline/server-minted/` of the tamga-rust repository, branch
`feat/offline-activation` (commit `7fb1adec70cd85ef8d82c8bc297326f562c5c160`), with the same
SHA-256 as its own PROVENANCE.md. ML-DSA signing is randomised: they are verify-only.

| file | SHA-256 |
|---|---|
| `server-minted/activate_valid.req` | `c98d9ecc929458ff32175caf5d992d681c56415efd52591eb59f4d63a7a68d94` |
| `server-minted/activate_valid.tamga` | `ac6cb432c92e5212fe9d8636a5e91f5c801a02551443eabb85570c9f4b8cf04e` |
| `server-minted/manifest.json` | `bc4eac21b99515e70421fe0a551568de79f88fbe14f651037f3389907b172ca5` |
| `server-minted/renew_older_than_activation.req` | `0fc08e71169944136ddf7e26631aba2b8d76bccbec46f1b651f40e1ea6f6add0` |
| `server-minted/renew_older_than_activation.tamga` | `ca7acc4e867ece8a3f9033d53acb372dadc18d3f84ac4919cd1f5fa33a85a174` |
| `server-minted/renew_valid.req` | `42141e4ac07ab594d2cdf4ec8c1feefd2c7c0cf41768908d69afcbef1601cbf4` |
| `server-minted/renew_valid.tamga` | `a1b9a5bd33080021a889acac6cadf447674b64b14278aba36ebb7039eedd32cd` |

`OfflineVectorProvenanceTest` recomputes every hash on every build.
