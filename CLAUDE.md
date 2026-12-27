# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`tamga-java` is the official Java SDK for Tamga (`sh.tamga:tamga-sdk` on Maven Central) — license
activation, offline license/machine verification, and machine/component/process management for
Java and (eventually) Android applications. Cryptographic verification is implemented natively in
Java — see "Crypto Architecture" below for why, and how this differs from the JNI-binding design
this repo started with. The protocol/feature spec this SDK is built against — every field name,
endpoint, and enum value comes from it — is the Tamga API protocol specification, referenced
throughout this file by that name. It is maintained privately and is not linkable from public
documentation.

**Java baseline: 11** (`options.release = 11`); JDK 17 is only the build toolchain and the lower CI
leg.

**Current state: complete.** `crypto/` (AES-256-GCM, HKDF-SHA256, ML-DSA-87),
`checkout/` (`LicenseFile`, `MachineFile`), `proof/` (`OfflineProofV3`), and the HTTP surface (`TamgaClient`'s 31 endpoint methods, `Transport`,
`AuthTransport`'s seven forms, the JSON:API error model, the entitlement cache, both heartbeat
schedulers, and the full `Policy`/`ValidationCode` types) are all implemented and tested — 478
tests, instruction coverage well above the 80% gate. ML-DSA-87 (FIPS 204, pure, with a context
string per format) is the only asymmetric signature this SDK verifies (Tamga API 0.6.0 and newer;
see "ML-DSA-87 wire contract" below).

The normative description of the network surface is
`../docs/api-client-contract.md`, derived from `tamga-go`. Behavioural changes to
`TamgaClient`/`Transport` should update that document too, or the fleet drifts apart again.

## Crypto Architecture

Every cryptographic operation is implemented natively in Java, in `sh.tamga.sdk.crypto`:

1. ML-DSA-87 verify (every signed format: `.lic`, `.machine`, offline proof v3, signed
   validation responses) — `crypto.MlDsa87`, over BouncyCastle's lightweight `MLDSASigner` with
   `ParametersWithContext` (`org.bouncycastle:bcprov-jdk18on`, Java 8+, never registered as a JCA
   provider). The JDK's own ML-DSA (JDK 24+) has no public API for a FIPS 204 context string
   (JDK-8351351 keeps it internal), and every Tamga signature has one, so the JDK provider cannot
   verify them; that is the only reason for the dependency, and why the Java 11 floor stands.
2. AES-256-GCM open/seal (license/machine file decrypt) — `javax.crypto.Cipher`, JDK built-in.
3. HKDF-SHA256 derive (BOTH license-file and machine-file decrypt key derivation, with different
   salt/`info` per format) — hand-rolled RFC 5869 over `javax.crypto.Mac`, JDK built-in.

**Everything else is hand-rolled, idiomatic Java, unchanged from before this pivot.** HTTP
transport is built directly on OkHttp — never used for crypto. If you find yourself
importing `org.bouncycastle` from outside `sh.tamga.sdk.crypto` (tests excepted, for signing
fixtures; and `sh.tamga.sdk.testing`, below), or importing `sh.tamga.sdk.crypto` from outside
`crypto/`, `checkout/`, `proof/`, `offline/` (AES-GCM and HKDF for the sealed state) or `testing/`, stop — those are the only packages allowed to touch
either.

`sh.tamga.sdk.testing` is the one signing surface in the main artifact, and it is **test-only**: a
throwaway ML-DSA-87 key (`TestSigningKey`) plus builders for licence/machine files, `v3.` proofs,
signed validation responses and key sets (`TestFiles`, `TestPayloads`, `TestProofs`,
`TestResponses`, `TestKeySets`, `TestBundles`), so an integrator's own tests can feed the public verifiers. It is
the reason that package is allowed the two imports above. Rules for it: nothing in production
code may import it, the verify path must not depend on it, it must never expose or import a
private key (only `generate()` / `fromSeed(32 bytes)`), and its builders sign exactly the
server's wire format — change one and `src/test/java/sh/tamga/sdk/testing` must still round-trip
through the public verifiers, with the server-produced vectors (not these builders) remaining the
evidence for the format.

### ML-DSA-87 wire contract

Set by the shared brief for the ML-DSA migration (tamga-api `docs/sdk.md`, Cryptography policy);
the server vectors in `src/test/resources/vectors` (see `PROVENANCE.md` there) are the evidence,
never this repo's own output.

- Contexts (ASCII, no terminator), `MlDsa87.Context`: licence file `tamga/license-file/v1`,
  machine file `tamga/machine-file/v1`, offline proof `tamga/offline-proof/v3`, validation
  response `tamga/validation-response/v1`. **The caller's API picks the context, never the
  input**: `LicenseFile` always uses the licence-file context, `MachineFile` the machine-file one.
  A certificate's `BEGIN` label is outside the signed bytes and attacker-controlled, so it is only
  ever *required* to match (`PemEnvelope.strip`), never mapped to a context — a verifier that
  mapped label → context would accept a genuine machine file in a "verify licence file" call. The
  library encodes the context (`0x00 ‖ len ‖ ctx ‖ M`); never emulate it by prepending. The enum
  makes the empty context unrepresentable. Cross-kind and `wrong_context` tests pin all of this.
- Public key: `SubjectPublicKeyInfo` DER, standard base64, exactly 2614 bytes = the fixed 22-byte
  prefix `30820a32300b060960864801650304031303820a2100` + the 2592-byte raw key
  (`MlDsa87.isValidPublicKey`). Account attribute `mlDsa87PublicKey`; key set
  `attributes.publicKey` with `algorithm: "ml_dsa_87"`.
- Signature: exactly 4627 bytes; any other length is `false` before BouncyCastle runs.
- `kid`: first 8 bytes of SHA-384 over the SPKI **DER bytes** (not the base64 string), lower-case
  hex, 16 characters (`MlDsa87.keyId`).
- File `alg`: exactly `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87` (`checkout/OfflineFileAlg`,
  exact equality); anything else is `UnsupportedAlgorithmException`, never a fallback. `alg` is
  not signed and the context does not cover it, so it is pinned, never trusted.
- Offline proof: `v3.<payload>.<signature>` from `meta.proof`; the signature (4627 bytes,
  base64url without padding) covers the ASCII bytes of the middle segment and is verified before
  decoding. `meta.proof_v2`, `v2.` and `v1x0.` are gone.
- Signed responses: request header `Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="..."`;
  a signed 2xx body is `{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}`
  — no signature headers exist. Strict parse (Jackson `STRICT_DUPLICATE_DETECTION` +
  `FAIL_ON_TRAILING_TOKENS`, exact member sets, padded standard base64 checked by hand), full-match
  `[0-9]` regexes with `alg="ml-dsa-87"`, `sha-512` digests, the `keyid` key **only** (no fallback
  to other keys), then the 60 s `created`/`ts` check; the decoded `body` is what gets returned.
- `GET .../signing-keys` publishes only `algorithm: "ml_dsa_87"`; a row of any other algorithm is
  skipped and reported through `SigningKeySet.skippedKeyIds()`.
- `LicenseScheme`: `ML_DSA_87_SIGN` or null/empty (the same); every other string is `UNKNOWN`,
  which `MachineFile` refuses with `SchemeNotSupportedException`. Reading never throws, and an
  unknown value is never read as the default or as "unsigned".
- ML-DSA signing is randomised (hedged), so the vectors are verify-only: never assert that a
  signature this repo produces equals a committed one.

### Why native, not bound to tamga-c

This repo originally planned to bind to `tamga-c` (the Rust reference implementation) via JNI, the
same way `tamga-swift` originally planned an FFI binding to the same library. Both pivoted to
native reimplementation for the same reason: a cross-repo security audit found a real
curve-confusion vulnerability class (an ECDSA verifier that never pins the expected curve, so it
runs verification math using whatever curve an attacker-supplied key claims to be) independently
present in 3 of 5 from-scratch SDK reimplementations at the time — real evidence that
reimplementation carries real risk — but the binding architecture's own cross-platform CI/build
cost proved substantial in practice for `tamga-swift`. Given that trade-off, both repos moved to
native reimplementation, with the explicit mitigation that every crypto primitive gets the same
rigor the audit was checking for in the first place.

That mitigation paid off directly here: **empirically confirmed** (via a real compiled/executed
probe, not assumed) that `KeyFactory.getInstance("EC").generatePublic(...)` does not validate a
parsed X.509 `SubjectPublicKeyInfo`'s declared curve OID — the exact same curve-confusion gap
class, this time inside the JDK's own `java.security` package. The ECDSA verifier closed this with an
explicit post-parse comparison of the parsed key's curve parameters. That EC verifier is gone with
the ML-DSA migration, but the discipline carries over: `MlDsa87` accepts only the exact 2614-byte
`id-ml-dsa-87` SPKI and an exact-length signature before any verification math, and takes the
FIPS 204 context from the caller's API rather than from anything in the input.

A second, independent finding from the same discipline: Java's `String.compareTo()` genuinely
diverges from UTF-8 byte order for the same class of adversarial pair that broke tamga-js's
`canonicalJson.ts` (an astral-plane character sorts on the wrong side of a BMP private-use
character under UTF-16 code-unit order vs. UTF-8 byte order) — confirmed via a real probe, not
assumed. `CanonicalJson` sorts object keys via `Arrays.compareUnsigned` over each key's UTF-8
bytes explicitly, never relying on `String.compareTo()`/`TreeMap`'s natural ordering. See
`CanonicalJson.java`'s Javadoc.

## Architecture

```
tamga-java/
├── settings.gradle.kts                     # rootProject.name = "tamga-sdk", single module
├── build.gradle.kts                        # group = "sh.tamga", artifactId = "tamga-sdk"
├── gradle/wrapper/                         # pinned Gradle wrapper (9.9.3; build JDK = Temurin 17)
├── config/
│   ├── checkstyle/google_checks.xml        # Google Java Style, wired via the checkstyle plugin
│   └── spotbugs/exclude.xml                # near-empty; see file header before adding excludes
├── src/
│   ├── main/
│   │   └── java/sh/tamga/sdk/
│   │       ├── TamgaClient.java            # entry point; builder requires accountId + auth
│   │       ├── Transport.java              # OkHttp-based transport — hand-rolled
│   │       ├── AuthTransport.java          # the seven auth forms, as static factories
│   │       ├── EntitlementCache.java       # 60s TTL, keyed by license id
│   │       ├── HeartbeatScheduler.java     # 600s default window (Process one is a fixed 30s)
│   │       ├── model/                      # License, Machine, Component, Process, Entitlement,
│   │       │                               #   Policy, Scope, ValidationCode/Meta, Page,
│   │       │                               #   CanonicalJson, TamgaJsonMapper
│   │       ├── crypto/                     # AesGcm, Hkdf, MlDsa87 (BouncyCastle, with context)
│   │       ├── checkout/                   # LicenseFile, MachineFile — PEM parse/verify/decrypt
│   │       ├── fingerprint/                # hardware fingerprint detection (tamga-hw-v1); see
│   │       │                               #   "Hardware fingerprint detection" below
│   │       ├── proof/                      # OfflineProofV3 — ML-DSA-87, v3.<payload>.<sig>
│   │       └── error/                      # TamgaCheckoutException, TamgaApiException + 13 typed
│   │                                       #   subclasses, TamgaTransportException
│   └── test/java/sh/tamga/sdk/             # JUnit 5 + AssertJ, mirrors src/main package-for-package
└── .github/workflows/
    ├── ci.yml                              # checkstyle + spotbugs + check (JUnit5/JaCoCo) + codecov
    └── release.yml                         # release-please, then publishToMavenCentral gated on
                                            #   its release_created output (NOT on a
                                            #   `release: published` trigger — see the workflow
                                            #   header for why that never fired)
```

There is no server here and no `tamga-web`-equivalent binary — `tamga-sdk` is the one artifact
consumers depend on.

## Dev Commands

```bash
./gradlew build              # compile + package (sources/javadoc jars come from the publish plugin, NOT withSourcesJar/withJavadocJar — see build.gradle.kts)
./gradlew test                # JUnit 5 only, no coverage gate
./gradlew check               # checkstyleMain/Test + spotbugsMain/Test + test + jacocoTestCoverageVerification (80% gate)
./gradlew checkstyleMain checkstyleTest   # lint only
./gradlew spotbugsMain spotbugsTest       # static analysis only
./gradlew jacocoTestReport                # HTML/XML coverage report without the gate
./gradlew testWithoutJna                  # the fingerprint tests with JNA removed from the classpath
./gradlew -q fingerprintExample --args="<account-uuid>"   # prints only `<hex> <source label>`
```

There is no `just`-style task runner in this repo — the Gradle wrapper (`./gradlew`, never a
locally-installed `gradle`) is the whole toolchain. Always use the wrapper:
it pins the exact Gradle version (`gradle/wrapper/gradle-wrapper.properties`) this repo builds
against, and that pin matters — see "Gradle/Checkstyle version coupling" below.

## GOTCHAS — from the Tamga API protocol specification's "Known Server-Side Gaps"

These are real, verified discrepancies between what the server *appears* to support and what it
actually does. Building this SDK's UX around the wrong side of any of these will either silently
no-op or advertise a guarantee the server doesn't enforce. Only the gaps relevant to this SDK's
scope (license validation, checkout, machine management, offline proof) are listed — see the
source doc for the full set, including analytics/EE items that don't touch this SDK at all.

- **The upgrade-check endpoint works now, and is implemented** as `checkForUpgrade`. The previous directive here — "`GET
  /releases/actions/upgrade` crashes at runtime and there is no download route" — was verified
  false against the server and is deleted; it was forbidding work that is buildable. The route is
  live, public (`OptionalAuth`), and enforces the product's distribution strategy. Real
  constraints to encode when it is implemented: an up-to-date caller gets **204 with an empty
  body**, so an "optional release" return type that cannot distinguish 204 from a decode failure
  is wrong; omitting `constraint` defaults to patch-only (`~x.y.z`); omitting `channel` matches
  **every** channel including alpha and dev, so require it at the API level; the handler uses a
  bare query extractor, so a malformed query answers **plain-text 400**, not JSON:API.
- **The artifact read and download routes are reachable now, and are implemented.** The previous
  directive here — "`artifact.download` is in no role's default permission set, so that one is
  genuinely blocked upstream" — was true when written and is no longer: tamga-api `e6d317b`
  ("grant artifact.download explicitly and gate the download route") added `artifact.download` to
  `Role::LicenseToken` (`authz/mod.rs:265`) and routed a real handler. It added exactly that one
  string; `artifact.read` (`:264`) was already there, so listing and showing an artifact's metadata
  was never the blocked half — only fetching its bytes was.
  `listArtifacts`, `getArtifact` and `requestArtifactDownload` cover them. Three constraints the
  implementation encodes, each with a plausible wrong answer:
  - **The download answers `303 See Other`** to a short-lived presigned storage URL, and the
    client always sends `?redirect=false` instead, then hands the caller a URL to fetch with **no**
    credentials. Two measured reasons, either sufficient. (a) Credentials survive a followed
    redirect: probed against okhttp 5.4.0 with a two-server harness, a *cross-origin* redirect
    strips `Authorization` but replays a directly-set `Cookie` — which is exactly how
    `AuthTransport.sessionCookie` sends its credential — while a *same-origin* redirect carries
    both intact, licence key included. Same-origin is a supported deployment: an `s3_endpoint`
    with path-style addressing serves storage from the API's own origin. (b) Following it buffers
    the artifact, and `Transport` caps a response at 32 MiB while the server accepts 1 GiB uploads.
    The `OkHttpClient` this SDK builds also refuses redirects outright, so the `303` would surface
    as an error rather than being followed, but a caller supplying their own client opts out of
    that. Both behaviours are OkHttp's own and not portable. Measured on the two clients a Java
    application would actually use, both credential kinds on one request, first leg asserted:

    | followed redirect | okhttp 5.4.0 | `java.net.http.HttpClient` (JDK 17) |
    |---|---|---|
    | cross-origin | `Authorization` stripped, **`Cookie` forwarded** | both stripped |
    | same-origin | both forwarded | both forwarded |

    Note the JDK client strips a directly-set `Cookie` cross-origin, which the fleet's working
    generalisation ("platforms protect the header named `Authorization`, not credentials by
    nature") does not predict — four other runtimes forward it. So do not carry any of these
    findings to another port, or to another client in this one, without re-measuring. What every
    measurement so far agrees on is the same-origin case: everything forwards.
  - **`redirectUrl` is server-chosen input, so it is validated before being handed back.** Absent,
    relative, or any scheme but `http`/`https` (`file:` being the obvious one) is refused with
    `TamgaTransportException`. `HttpUrl.parse` is the check: measured to return null for `file:`,
    `ftp:`, `jar:`, `javascript:`, a relative path and a Windows path, while accepting the scheme
    case-insensitively. "It parsed" is a weaker test than "it is an HTTP URL" and several of this
    fleet's ports had only the former.
  - **A bad `ttl` answers `422 PRESIGN_TTL_INVALID`, not `TTL_INVALID`** (`artifacts/service.rs:33`
    vs `check_out_license.rs:48`). The prefix matters: `TamgaApiException.TtlInvalidException` is
    keyed on the unprefixed code, so the download's version does **not** land there. The client
    validates the range locally against the server's own bounds, so a caller should not be able to
    provoke it at all.
  - **`ArtifactAttributes` is `rename_all = "camelCase"` AND carries explicit
    `#[serde(rename = "created")]` / `#[serde(rename = "updated")]`** (`artifacts/serializer.rs:20`,
    `:34-37`). So the wire names are `redirectUrl` but `created`/`updated` — **not**
    `createdAt`/`updatedAt`. Applying camelCase uniformly reads two null timestamps and nothing
    complains. `Release` carries the same pair of rules.
  - **The download handler enforces the owning release's read gate as well as the permission**
    (`releases::service::enforce_release_access`), so a `403` there is not necessarily an auth
    misconfiguration: a `CLOSED` distribution strategy admits only admins, developers and product
    tokens. Suspension, expiry and entitlements are checked on the same path, and all four
    refusals carry the generic `FORBIDDEN` code, differing only in `detail`.

  `artifact.create` / `.update` / `.delete` remain absent from `Role::LicenseToken`, so create,
  update, delete and upload stay out of scope and are deliberately not modelled.
- **The fingerprint a caller supplies is stored raw, so canonicalising it is the SDK's job.**
  `fingerprint TEXT NOT NULL` — no length limit, no `CHECK`, no normalisation — unique per
  `(license_id, fingerprint)`. All eight SDKs sent the caller's string byte-for-byte, so
  `"ABC-123"`, `"abc-123"` and `" ABC-123 "` were three machines on three seats. `Fingerprint`
  fixes the combining rule and nothing else. Two boundaries that must not move:
  - **It reads no hardware identifiers, and must not start.** What identifies a machine is a
    product decision — a cloned VM template shares them, a container has none, a replaced
    motherboard changes them — and no default suits both a desktop app and a Kubernetes sidecar.
  - **Do not add Unicode normalisation, even though the JDK has `java.text.Normalizer`.** NFC needs
    a new dependency in Rust and Go and ICU or hand-rolled tables in C11, so a rule Java alone
    could implement would make Java the port that silently disagrees with the other seven: one
    machine, two fingerprints, two seats. The absence is a constraint, not an oversight.

  Two Java-specific traps, both pinned by tests and both confirmed by mutation:
  - `String.trim()` strips every character at or below U+0020, which is wider than the spec's
    ASCII whitespace set, so it would swallow a leading NUL or BEL that must be **rejected**.
    `String.strip()` is wrong the other way: it removes Unicode whitespace (U+2028, U+3000 — but
    NOT U+00A0, which `Character.isWhitespace` rejects, so a test built only on U+00A0 passes
    under `strip()` and proves nothing).
  - **Read the vector file as UTF-8 explicitly.** Java's platform default is only UTF-8 from Java
    18 (JEP 400), this artifact targets 11, and CI has a `windows-latest` leg on Temurin 17 where
    the default is the ANSI code page. One vector holds a raw non-ASCII byte; every other is pure
    ASCII, so a mis-decoding reader looks green everywhere except that one leg.
    `FingerprintVectors.assertDecodedAsUtf8()` states the failure instead of leaving it as a digest
    mismatch.

  Note on the sort: the spec says bytewise over UTF-8, and the implementation does that, but **no
  test here can distinguish it from `String.compareTo`**. Labels are unique and ASCII-printable, so
  two components always differ at an ASCII position inside `label=`, before any value is reached —
  and at an ASCII position byte order, UTF-16 code-unit order and code-point order coincide. The
  sort mutations that do bite are label-only-vs-whole-component and case-insensitivity.

- **Auth IS enforced server-side, and license-key auth is off by default.** The previous claim
  here ("no auth is enforced today") was false. Every endpoint this SDK calls is authenticated,
  and `Authorization: License <key>` additionally requires the license's policy to set
  `authentication_strategy` to `LICENSE` or `MIXED`. The column **defaults to `TOKEN`**, and
  `NONE` behaves the same way, so an otherwise perfect key answers `401 LICENSE_NOT_ALLOWED` on
  every call until an operator changes the policy. Treat that code as a configuration
  precondition, never as a retryable auth failure or a "wrong key" prompt. Two sibling front-door
  rejections apply to the same credential: `401 LICENSE_SUSPENDED` for a suspended license, and
  `401 LICENSE_EXPIRED` for an expired one whose policy uses `REVOKE_ACCESS` (under the other
  three expiration strategies an expired license still authenticates and validate reports
  `EXPIRED`). All three, plus the four create-time limit codes and `TOO_MANY_PROCESSES`, are
  mapped to their own `TamgaApiException` subclasses.
- **20 of 25 `ValidationCode` values are reachable, and the scope story has changed twice over.**
  Model all 25 (`CLONE_DETECTED` needs a fingerprint-scoped validation and `clone_response = RESTRICT`) with lenient/unknown-value decoding (`@JsonEnumDefaultValue` on `UNKNOWN`), but
  don't build UI/UX around the 5 that are declared and never emitted (`BANNED`,
  `COMPONENTS_SCOPE_MISMATCH`, `CHECKSUM_SCOPE_MISMATCH`, `VERSION_SCOPE_MISMATCH`, and
  `NOT_FOUND`, which surfaces as an HTTP 404 instead of this code). `HEARTBEAT_NOT_STARTED`/
  `HEARTBEAT_DEAD` come from the fingerprint scope under `require_heartbeat`, `TOO_MANY_USERS`
  from all three validate routes; none joins `overLimit()`. The `Scope` fields split three ways
  now:
  - `product`/`policy`/`user`/`environment` — enforced, as always.
  - `entitlements`/`fingerprint` — **now genuinely enforced**, so `ENTITLEMENTS_MISSING` and
    `FINGERPRINT_SCOPE_MISMATCH` are real verdicts. `entitlements` takes entitlement **codes**
    (not the UUIDs the attach/detach bodies use), compared case-insensitively and de-duplicated,
    satisfied by policy-inherited entitlements as well as direct ones; an empty list asserts
    nothing. `fingerprint` matches any machine of the license regardless of heartbeat status.
  - `version`/`checksum` — **not ignored: fatal.** The server answers `422 SCOPE_NOT_SUPPORTED`
    the moment either is present, before any validation runs, so the caller gets no verdict at
    all. `Scope.toRequestMap()` therefore drops both and the two `with*` methods are
    `@Deprecated`; that degrades a caller who sets one to a working validate instead of a hard
    failure. Do not add a typed `SCOPE_NOT_SUPPORTED` error — the generic API-error path covers
    it, and the fleet decision was to keep this patch-safe everywhere.
- **HTTP 429 is live and must be handled once `Transport` exists.** The server returns it, and the
  rest of the SDK fleet already ships the handling: parsed and capped `Retry-After`, jittered
  exponential backoff, auto-retry scoped to `GET` plus the seven safe `POST` actions (`validate`,
  `validate-key`, `check-in`, `check-out`, `ping`, `ping-heartbeat`, `reset-heartbeat`), with
  resource creation deliberately excluded. `ping-heartbeat`/`reset-heartbeat` were previously
  excluded on the reasoning that suffix matching must not confuse them with `/actions/ping` —
  true, which is why they are listed in their own right rather than folded in. Both are bare
  `SET last_heartbeat_at = NOW()` writes with no seat-burning risk, and the rate limiter buckets
  per **route pattern**, so an entire fleet shares one budget on that path: a dropped 429 there
  leaves the machine reading `DEAD` until some later ping lands (a staleness report, not a cull —
  see the `DEAD` bullet below). `RateLimitTest` now pins the opposite of what it used to.
  Implemented in `Transport`: see `isRetryable`, `parseRetryAfterSeconds` and `retryDelayMillis`,
  and `RateLimitTest` for the regressions that pin the policy — in particular that `POST
  /machines` makes exactly one call.
- **The `x-ratelimit-*` headers ARE set — four of them, not three.** `ResponseMetadata`'s Javadoc
  used to call them "present in the server's CORS allowlist only, never set by a handler"; that
  was false on both counts and is corrected. `shared/rate_limit/middleware.rs:140-143` writes
  `x-ratelimit-limit`, `-remaining`, `-reset` **and** `-window` onto the response it is about to
  return, throttled or not, and `router.rs:123-126` additionally exposes all four to browsers.
  Note the fleet spec and `docs/api-client-contract.md` both say three are set with `window`
  "CORS-only" — `window` is written by the same `insert_num` run as the other three, one line
  below them. They are modeled as `RateLimitInfo`, reached via `ResponseMetadata.rateLimit()`,
  which is **additive**: the four-argument `ResponseMetadata` constructor is untouched and now
  delegates with `RateLimitInfo.absent()`, because unlike the 0.x SDKs in this fleet a `^1.3`
  consumer auto-upgrades into a minor. Two traps encoded in the type: `reset` is an absolute Unix
  timestamp (`reset_at: now + ttl`, `rate_limit/mod.rs:81`), not a delay; and every field is
  `ABSENT` (`-1`) rather than `0` when the middleware wrote nothing, which is what happens
  whenever `build_rate_limiter` returns `None` (`startup.rs:72-88`) and rate limiting is off
  entirely. `window` is currently the constant `1` (`middleware.rs:27`).
  ⚠️ The bag itself only reaches callers through `TamgaApiException.responseMetadata()` —
  `Transport.metadataOf` is called from `throwIfError` and nowhere else, so a successful response
  discards its metadata. The fleet contract's "attach it to successful responses **and** to every
  API error" is therefore not yet true here; surfacing it on the success path would change every
  endpoint's return type and is deliberately not part of M19.
- **Machine creation enforces the policy's limits — through the overage strategy.** The old
  directive ("no policy limit is checked at creation; limits surface only through validation") was
  false. `POST /machines` rejects with `422 MACHINE_LIMIT_EXCEEDED` / `CORE_LIMIT_EXCEEDED` /
  `MEMORY_LIMIT_EXCEEDED` / `DISK_LIMIT_EXCEEDED` — but that check runs through
  `policy.overage_strategy`, so under `ALLOW_ACCESS` or `ALLOW_1_25X_OVERAGE` the create still
  succeeds and the limit only appears at validate. **Both paths are live**, which is why
  `activateMachine` keeps the create→validate→rollback sequence *and* catches the create-time 422.
  It normalizes the create-time code onto the validation vocabulary
  (`ValidationCode.fromMachineLimitErrorCode`) and throws the same
  `TamgaMachineOverLimitException` either way, so product code never has to handle two sets of
  names for one condition; `rolledBack()` says which path ran. Uniqueness is checked *before* the
  limits, so a re-activation is `409 FINGERPRINT_TAKEN` and must never be translated into an
  over-limit verdict — telling a customer to buy seats for a machine they already licensed is the
  exact failure that ordering exists to prevent.
- **Machine `memory` and `disk` are MEGABYTES, not bytes.** Both the resource model and the
  create-options builder said bytes. A caller reporting 16 GiB as `17179869184` inflates the
  license's `machines_memory_count` by a factor of 1,048,576 and the *next* activation on that
  license fails with `MEMORY_LIMIT_EXCEEDED` — a bug that only ever shows up on someone else's
  machine.
- **The entitlements listing does not paginate.** `GET /licenses/{id}/entitlements` is a union of
  directly attached and policy-inherited rows, which one keyset cursor cannot describe, so the
  server reads `page[after]` into a field it never uses (and would reject a non-UUID cursor
  outright). `listEntitlements` therefore never sends the parameter and always reports
  `nextCursor == null`; a license with more than 100 effective entitlements **cannot be
  enumerated completely** through this route, so a `false` from `hasEntitlement` is only
  authoritative below that ceiling. Two related items on the same route: entitlement resources
  carry an `inherited` flag (exposed as `Entitlement.inherited()`, `null` on responses that do not
  send it) — an inherited entitlement cannot be detached and **`getEntitlement` answers 404 for
  it**, so list-then-get-each is not a valid pattern here. `/machines/{id}/components` is
  different: keyset paging genuinely works there, do not "fix" it to match.
- **Never let the server pick the page size.** Its default is 25, these listings carry no
  `meta.page` and no `links`, and the only end-of-list signal is a page shorter than a limit the
  client already knows — so an omitted `limit` truncated silently at 25 with no cursor to
  continue from. `TamgaClient` sends the server maximum (100) explicitly when the caller does not
  choose one.
- **Quick-validate DOES touch the license, unless the request carries `Origin`.** The javadoc used
  to say the exact opposite. `GET /licenses/{id}/actions/validate` writes `last_validated_at`, and
  the server skips that write entirely when an `Origin` header is present — with a
  byte-identical response either way, so a caller cannot tell. That column decides whether a
  machine-less license reports `INACTIVE` and is the baseline for the check-in-overdue worker, so
  behind a proxy that adds `Origin` neither can ever move. This SDK never sets `Origin` itself;
  the only genuinely side-effect-free path is `POST validate` with `meta.skip_touch: true`.
- **`resetHeartbeat` and `generateOfflineProof` are always 403 for a license-key credential.**
  Both are gated on **role**, not permission: admin/developer/product/environment tokens only.
  `LicenseToken` fails even though it holds `machine.proofs.generate`. This matters most for
  `resetHeartbeat`, which is the only server-side way to unstick a wedged heartbeat job —
  presenting it to an embedded client as a recovery tool promises a recovery that cannot happen.
- **Two more legal strategy values exist:** `expiration_strategy` also accepts `REVOKE_ACCESS`
  (the only one of the four that blocks *authentication* rather than just the validation verdict),
  and `authentication_strategy` also accepts `NONE` (which behaves like `TOKEN` at the auth gate —
  it does not mean "no auth required"). Both are on `Policy.ExpirationStrategy` /
  `Policy.AuthenticationStrategy`.
- **The default request timeout must not equal the server's.** The server runs its own 30 s
  `TimeoutLayer`; matching it exactly makes the two race, and the local timeout usually wins,
  throwing away the server's `504` and with it the `X-Request-Id` that is the only handle support
  has on a slow request. `TamgaClient.DEFAULT_TIMEOUT` is 45 s for that reason.
- **`Tamga-Environment` is read by the server (EE only).** `TamgaClient.Builder.environment` sends
  it on every API request; a Community server answers `402 EE_REQUIRED`. It is never sent to the
  presigned storage URL.
- **Artifact downloads go through `ArtifactFetcher`**, a client derived from the configured one with
  interceptors, cookie jar, authenticator, cache and call timeout removed. Keep it that way: the
  presigned URL is the credential. It checks `filesize` and `checksum` while streaming and fails
  closed on a checksum it cannot verify.
- **Installation identity and heartbeat sequence** (`InstallationIdentity`, `HeartbeatSequence`):
  fingerprint is SHA-256 of `tamga-install-v1:<id>` (shared cross-SDK vector in
  `InstallationIdentityTest`), the sequence is stored before a ping returns, the boot nonce is
  per process and never stored, and a damaged record is never regenerated. Its `StateBackend` is
  separate from the offline activator's.
- **Fresh policies default to non-existent enum variants.** `overage_strategy` defaults to the
  literal string `"DENY_ACCESS"` and `heartbeat_resurrection_strategy` to `"NO_RESURRECTION"` —
  neither is a real variant. The server silently treats both as the "no restriction" variant
  (`NO_OVERAGE`/`NO_REVIVE`). Deserializers here must not crash on these strings and must not
  invent fake enum cases implying restrictive behavior the server doesn't actually have.
  Implemented: `Policy` keeps all three strategy fields as raw strings and exposes
  `effectiveOverageStrategy()`/`effectiveResurrectionStrategy()`/`effectiveCullStrategy()`
  normalizers. Read the raw field and you get a false negative; `"DENY_ACCESS"` in particular
  reads as maximally restrictive and means the opposite.
- **The machine heartbeat window IS policy-driven; 600s is only the fallback.**
  `Policy::effective_heartbeat_duration_secs` returns `policy.heartbeat_duration` when the policy
  sets it and 600 only when it is null, and the cull job's claim query agrees
  (`COALESCE(p.heartbeat_duration, 600)`). An earlier note here claimed the window was a hardcoded
  600s regardless of the policy — that was false and is reversed. The **process** window is
  genuinely hardcoded, at a fixed `INTERVAL '30 seconds'` with no resurrection grace period.
- **The default ping interval still assumes the 600s fallback, but no longer has to.**
  `HeartbeatScheduler.DEFAULT_INTERVAL` is a third of `WINDOW` (600s), so on a policy with a
  shorter `heartbeat_duration` the default ping rate is too slow and the machine goes `DEAD`
  between pings. Callers on such a policy must set the interval themselves. This SDK exposes no
  `getPolicy`/`getMachine`, so the window is not directly readable — and `Machine.nextHeartbeatAt`
  only helps on some routes. The server computes that field from the heartbeat window joined onto
  the machine row: `check-out` and `generate-offline-proof` resolve the machine through a
  policy-joined read and carry the true value (so `nextHeartbeatAt - lastHeartbeatAt` recovers the
  window there), while activate/create, `ping-heartbeat` and `reset-heartbeat` are bare writes with
  no join and always report the 600s fallback, as does `PATCH /machines/{id}`. Filed upstream as
  `tamga-api-internal#7`. The policy read now exists: `getLicensePolicy(licenseId)` returns the
  `Policy`, `Policy.effectiveHeartbeatWindow()` applies the same `heartbeat_duration`-else-600 rule
  the server does, and `HeartbeatScheduler.Builder.policy(...)` sizes the interval at a third of it.
  Use `getLicensePolicy`, **not** `getPolicy`: `policy.read` is absent from the `LicenseToken`
  permission set (`authz/mod.rs:236-261`), so the standalone policy route answers `403` under
  license-key auth while the nested one, gated on `license.read`, works. `DEFAULT_INTERVAL` is
  unchanged, so a caller who sets neither still gets the old behaviour.
- **The ping interval is floored at one second, fleet-wide.**
  `HeartbeatScheduler.MINIMUM_INTERVAL` is applied by `Builder.interval(...)`,
  `intervalForWindow(...)` and `ProcessHeartbeatScheduler.Builder.interval(...)`, which share the
  one constant rather than declaring their own. **The rule, so no reader has to run it: a positive
  value below 1s becomes 1s; `500ms` becomes `1s`; `45s` stays `45s`; null, zero and negative keep
  falling back to `DEFAULT_INTERVAL`, because they mean "unspecified" and not "as fast as
  possible". Nothing throws.** ⚠️ Do **not** "improve" this into a narrower guard on only the
  periods `scheduleAtFixedRate` refuses — that was the previous rule and it was replaced on
  measurement. Measured on this repo's Temurin 17 toolchain: period `0` and `-1` throw
  `IllegalArgumentException`, and period `1` is honoured **exactly**, at ~1000 ticks/sec. A guard
  drawn around what the executor rejects therefore clamps `0` and passes `1`, giving opposite
  treatment to two inputs with identical observable behaviour — a provenance property, not a
  safety one. The old guard also failed on its own terms: `Duration.ofNanos(500_000)` is neither
  zero nor negative, so it passed, and then `toMillis()` truncated it to `0` and `start()` threw
  the very exception the guard existed to prevent.
- **Liveness is judged on *truncated whole seconds*, and that is what settles whether the floor is
  safe on a short window.** `heartbeat_status_within`
  (`tamga-api/src/features/machines/model.rs:124-129`) computes
  `let age_secs = (Utc::now() - hb_ts).num_seconds(); let within_window = age_secs <= window_secs;`
  and chrono's `num_seconds()` truncates — `Duration::milliseconds(1999).num_seconds() == 1`. So a
  machine reads `DEAD` only once its age reaches **`window_secs + 1`** seconds; every window
  carries one free second. ⚠️ Do **not** restate this as "DEAD when age exceeds the window" — that
  pessimistic reading makes a 1s window look unserveable at a 1s ping when it has 2s of slack, and
  it was the basis of a window-aware-floor proposal that was investigated and rejected. What the
  floor genuinely costs is the `/3` divisor's "two consecutive losses": `heartbeat_duration` 3 is
  the first window where floor and divisor agree, 2 keeps one spare ping, 1 keeps none, and steady
  state holds all three. The single window the floor cannot hold is **`0`**, not `1` — its entire
  grace *is* that free second. The SDK deliberately does not chase it with a sub-second ping,
  which would tie the request rate to a truncation artifact rather than a protocol guarantee; a
  negative window is unserveable at any rate. Pinned window by window in `SchedulerWindowTest`,
  whose window-`0` test carries the standing caveat: if the server ever compares sub-second,
  window `0` becomes unserveable at any rate and window `1` becomes the genuine boundary case it
  is already mistaken for.
- **Deriving an interval from a policy defaults a non-positive window *before* dividing** — that is
  what `intervalForWindow`'s first branch is, and it must stay. `intervalForWindow(0)` is
  `intervalForWindow(WINDOW)` is `DEFAULT_INTERVAL`, so a stored `heartbeat_duration` of `0` gives
  a 200s ping rather than a 1s one. ⚠️ Do **not** "simplify" this into dividing the raw window and
  letting `MINIMUM_INTERVAL` catch the result: both reach the same verdict — the window is
  unserveable at any rate, since `effective_window_secs()` is
  `.map(i64::from).unwrap_or(HEARTBEAT_WINDOW_SECS)` and so replaces `None` only, meaning a stored
  `0` really is judged as a zero-length window — but they differ by **200x** in what failing
  costs: 18 requests an hour against 3600, from every machine that policy licenses, forever, to
  achieve nothing. That is the same self-inflicted denial of service this floor exists to prevent,
  reached from the other side. tamga-go and tamga-python derive it this way too; tamga-js floors to
  a 1000ms ping here, and that is the fleet divergence. The floor still governs a *caller-supplied*
  interval unchanged, which is the case where no window is known and 1s is the right bound.
- **A heartbeat scheduler must never stop on a status — any status.** The only row-is-gone signal
  is a **404 from the ping itself**, which is where re-activation belongs. A stale machine is
  always one successful ping away from `ALIVE`: the ping write is a bare
  `SET last_heartbeat_at = NOW()` with no resurrection check, so `heartbeat_resurrection_strategy`
  bounds the cull job and not the ping endpoint. Stopping, returning or short-circuiting the loop
  on a status is what strands the machine (tamga-python shipped exactly that bug).
  `HeartbeatScheduler` never gates a tick on the previous outcome, and
  `HeartbeatSchedulerTest.noHeartbeatStatusEndsTheLoopNotEvenDead` pins that.
- **A ping response can never report `DEAD` (M42).** Two directives have now been wrong here in
  opposite directions, so state the mechanism, not a scenario. The original ("DEAD means the row
  was culled, so re-activate instead of pinging") was false and was reversed. Its replacement kept
  the right rule but justified it with "a `DEAD` reading from a ping", which is also unreachable:
  `ping-heartbeat` writes `last_heartbeat_at = NOW()` and then derives `heartbeat_status` from that
  same timestamp (`heartbeat_status_within`, `machines/model.rs:124-146`), so the measured age is
  ~0 and the answer is always `ALIVE` or `RESURRECTED`. `reset-heartbeat` nulls the column
  (`NOT_STARTED`) and `create` never sets it (`NOT_STARTED`) either, so any `case DEAD` branch in a
  *ping tick callback* is dead code — reframe or drop it, but **do not** delete the enum constant
  or the model field, which are part of the wire model. `validate_license.rs` is the exception:
  since the API patch it does construct `ValidationCode::HeartbeatDead` (and
  `HeartbeatNotStarted`) when `scope.fingerprint` is set under `policy.require_heartbeat`, so a
  `case DEAD` branch on a *validate* response is genuinely reachable.
- **`DEAD` is real, and in this SDK it is reachable — through the checkout family.** It means only
  that the last ping is older than the window: `Machine::heartbeat_status*` derives it from
  `last_heartbeat_at` and never reads `policy.require_heartbeat`, which defaults to `FALSE` and is
  what the cull job requires (its claim query has `AND p.require_heartbeat`), so **on a default
  policy nothing is ever culled** and a machine sits in `DEAD` forever with its row and its seat
  still present. `check-out` and `generate-offline-proof` both resolve the machine via the
  policy-joined `queries::find_by_id`, so their serialized `heartbeat_status` is computed against
  the real window and can be `DEAD`: reachable here as `MachineFile.verifyAndDecrypt` (from
  `checkOutMachine`) and `OfflineProofResult.machine()`. Note the fleet-wide M42 note lists only
  ping/reset/create/validate and concludes `DEAD` is unobservable — that holds for those four
  routes and for SDKs without checkout, but **not** for tamga-java. `getMachine` and `listMachines`
  now show it directly, which is what makes a `case DEAD` branch in caller code reachable rather
  than dead.
- **Both checkout formats derive their AES key with HKDF-SHA256** (`crypto.Hkdf`), with different,
  non-interchangeable parameters: license files use salt `tamga:license-file-key-v1` / `info`
  `license-file` (`Hkdf.deriveLicenseFileKey`); machine files use salt
  `tamga:machine-file-key-v1` / `info` = the machine fingerprint (`Hkdf.deriveMachineFileKey`).
  The pre-v2 license-file transform (raw license-key bytes zero-padded/truncated to 32) is
  **removed, not deprecated** — its class is gone, so no caller can reach it. See `HkdfTest`'s
  explicit regression that the two derivations never collide.
- **Offline license files carry signed claims, and `alg` is matched exactly.** `alg` must be
  `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87`; the signed payload must carry `meta` claims (`iat`/`exp`/`jti`/`kid`);
  `exp` is enforced with a 60s clock-skew tolerance. v1 files are rejected outright with no
  fallback path — a real behavioral break for callers holding files issued before API 0.6.0. See
  `LicenseFile.verifyWithClaims`, `License.parseResourcePayloadWithClaims`, and `LicenseFileClaims`.
- **The license-checkout ML-DSA-87 signature covers the base64 *string bytes* of `enc`, not its
  decoded bytes.** This is the single most common implementation bug across every Tamga SDK. See
  the `CRITICAL:` note in `checkout/LicenseFile.java`'s Javadoc and the call site in `verify`, and
  `LicenseFileTest`'s dedicated regression signing the decoded bytes to confirm it fails.
- **Offline machine files carry signed claims too, and `alg` is matched exactly.** Earlier
  revisions of this file and of the SDK stated the opposite, and the consequence was that a
  checked-out machine verified forever. `checkout/OfflineFileAlg` is the single exact-equality
  check for both file types: a substring or prefix test would accept `base64+ml-dsa-87+v2`
  and `xbase64+ml-dsa-87` too. The signed payload carries the same `meta` claims a `.lic`
  file does and `MachineFile.verifyWithClaims` enforces `exp` with the SAME constant,
  `LicenseFile.CLOCK_SKEW_TOLERANCE_SECONDS` — never define a second one — raising the same
  `LicenseFileExpiredException`. A TTL-less checkout legitimately has no `exp`.
- **An encrypted `.machine` file's `enc` is `"<nonce_b64>.<ciphertext_b64>"` — two independently
  base64-encoded halves.** An encrypted `.lic` file's is a single `base64(nonce‖ciphertext‖tag)`
  blob. Same PEM envelope, same `{enc, sig, alg}` shape, same `aes-256-gcm+…` prefix, genuinely
  different framing: the server builds them through different functions. The doc comment on
  `machine_file.rs`'s own encoder still describes the single-blob form and is stale, which is what
  led all eight SDKs in this fleet to implement it that way. Branch on the encoding prefix from
  `alg`, never on whether a dot happens to be present, and never decode any of it before the
  signature over the whole `enc` STRING has verified.
- **`Base64Codec`'s use of the STRICT decoder is load-bearing — do not "helpfully" relax it.**
  Reading the dot-separated `enc` as one blob is wrong everywhere, but whether it *fails* depends
  entirely on the decoder. A 12-byte nonce always encodes to exactly 16 unpadded base64 characters,
  so `nonce_b64 + cipher_b64` is always a multiple of 4 and a decoder that ignores out-of-alphabet
  characters silently drops the `.` and reconstructs `nonce‖ciphertext‖tag` byte-for-byte — the old
  12-byte slice then lands correctly by accident. Measured on all four encrypted fixtures: 16 + 896
  = 912 chars, and a lenient decode reproduces the exact plaintext every time. That is why the
  sibling CPython and Node SDKs appeared to work. Java is only where the bug was *visible*, because
  `java.util.Base64.getDecoder()` rejects the `.`. Switching any of this to `getMimeDecoder()` would
  re-hide it and quietly soften the nonce/ciphertext guards; `MachineFileTest` pins the strict
  behaviour for exactly that reason.
- **A file's `kid` is the hash of the account's ML-DSA-87 SPKI DER, and the set computes it.**
  `key_id` is `lowercase_hex(SHA-384(SPKI DER bytes)[0..8])` — 16 characters, over the 2614 DER
  **bytes**, never the base64 string (`MlDsa87.keyId`, pinned by `MlDsa87Test` against the
  server's own vector). `SigningKeySet.of` computes each entry's id from its SPKI and **skips** an
  entry whose served resource `id` differs (`skippedKeyIds()` and `mismatchedKeyIds()`); `find`
  and `contains` match the computed id. Verification tries **every** key against the signature
  and **never reads the file's `kid`** — not to pick a key and not to pick an error. When nothing
  verifies the result is always `SignatureVerificationException(set.keyIds())`: its message
  carries the set's own ids only, never anything from the unverified file (a security review,
  shared by every SDK, removed the old decrypt-and-parse-to-label path and
  `UnknownSigningKeyException` with it). A signed validation response is the exception to "try
  every key": its `keyid` is outside the signed body, so only the named key is tried, and a
  key must be **live** there (`SigningKey.isLive()`: status exactly `"active"` and no `retired`
  time; a retired, missing, unknown or differently cased status is refused, because a response is
  signed live by the active key); pinned keys are live, and files and proofs still verify under
  every key in the set. Every account publishes an ML-DSA-87 key from
  creation, so the old "unpublished account key" sentinel (`SigningKeyNotPublishedException`) is
  gone.
  The route needs `account.read`, which `LicenseToken` lacks, so an embedded client must pin keys
  via `SigningKeySet.ofPublicKeys` (strict: a value that is not an ML-DSA-87 SPKI throws);
  `listSigningKeys()` is for admin-token callers.
- **`MachineFile`'s scheme parameter is only a guard.** The verifier is always ML-DSA-87, so the
  `LicenseScheme`-taking overloads (kept for source compatibility) accept `ML_DSA_87_SIGN` and
  `null` and throw `SchemeNotSupportedException` for anything else — before `alg` is looked at,
  matching the server's `422 SCHEME_NOT_SUPPORTED`. The `SigningKeySet` overloads need no scheme.
- **Offline-file tests use server-produced vectors for the wire format.**
  `src/test/resources/vectors/ml_dsa_vectors.json` (licence file plain and encrypted, machine
  file, the `wrong_context` set), `offline-proof-v3.json` and `response-signature.json` are copied
  from tamga-api (see `PROVENANCE.md`); `MlDsaVectorsTest`, `OfflineProofV3Test` and
  `ResponseSignatureVerifierTest` iterate them, with the negative cases (tampered
  message/signature, wrong key, wrong context, truncated or extended signatures, earlier `alg`
  strings, cross-kind labels). `machine-file-fixtures/` holds server-minted `.machine` files
  (`MachineFileFixtureTest`). Do not regenerate any of them from this repo.
  `CheckoutFixture`/`OfflineFiles` sign with a throwaway `MlDsaKey` and are fine for wiring and
  edge cases but are not evidence about the wire format.
- **A proof is verified over its own bytes.** `OfflineProofV3` checks the signature over the
  ASCII bytes of the middle base64url segment and only then decodes it; nothing is re-serialised.
  `model/CanonicalJson` remains as a public utility but nothing in the SDK needs it for verification.
- **`check_in_interval`'s wire values are adverbs, not nouns.** The server's accepted set is
  `["daily", "weekly", "monthly", "yearly"]` (`policies/enums.rs:27`), pinned by the identical list
  in the `policies` table's `CHECK` constraint and by the server's own
  `enum_lists_match_the_database` test. This SDK mapped `Policy.CheckInInterval` to
  `day`/`week`/`month`/`year`, so **every real policy decoded to `null`** — invisible until the
  policy read endpoints landed and something finally saw the field on the wire. The fleet contract
  document says lowercase nouns too and is wrong on the same point. `fromWireValue` accepts both
  spellings; `wireValue()` returns the adverb.
- **`listMachines` pages by OFFSET, and it is the only listing here that does.** It takes
  `page[number]`/`page[size]` (aliases `page`/`limit`), default size 25, clamped to 100, and
  answers a real `meta.page`. `listComponents` and `listMachineProcesses` are keyset (`limit` +
  `page[after]`, no metadata, cursor synthesized from a full page), and `listEntitlements` is
  neither. Hence `OffsetPage` alongside `Page` — do not merge them. **The `meta.page` keys mix
  casings**: `number`, `size` and `total` are bare, `total_pages` is renamed to `totalPages`
  (`shared/list_query.rs`), so a decoder assuming one convention reads three fields and silently
  misses the fourth.
- **There is no filter on the fingerprint itself on the machine collection.** The accepted filters are
  `filter[license]`, `filter[owner]`, `filter[group]`, `filter[platform]`,
  `filter[fingerprint_strength]` (the server's rating, below) and the free-text
  `filter[q]` — and `filter[q]` is a case-insensitive `ILIKE %term%` across `m.name`,
  `m.hostname` **and** `m.fingerprint`. So it narrows, it does not identify:
  `findMachineByFingerprint` sends it and then compares `fingerprint` exactly on the rows that
  return. A machine that merely *contains* the fingerprint in its hostname is not the machine.
- **`getPolicy` is always 403 for a license key; `getLicensePolicy` is not.** `policy.read` is
  absent from the `LicenseToken` permission set (`authz/mod.rs:236-261`), and
  `GET /policies/{id}` requires it. `GET /licenses/{id}/policy` is gated on `license.read`
  instead, which the license token does hold. Both are exposed, and the Javadoc on each points at
  the other; anything running under a license key wants the nested one.
- **`PATCH /machines/{id}` is the counterexample to the write-vs-read rule.** The durable form of
  the `DEAD` rule is "a response built off a write it just performed cannot say `DEAD`" — this
  route is a write that can, because its `UPDATE ... RETURNING` sets none of the heartbeat columns,
  so the status is judged against a clock it did not reset. The same `UPDATE` does not join
  `policies`, so its `next_heartbeat_at` is the 600s fallback. A machine from this route is
  therefore unusable for sizing a heartbeat interval, and `case DEAD` against it is reachable.
- **Machine and license reads are not confined to the caller's own license.** No machine route
  applies `require_license_scope`, and neither does `GET /licenses/{id}`, which additionally
  returns `attributes.key` in plain text. A credential with `license.read`/`machine.read` can
  therefore read every license and machine in the account. Reported upstream; no client can close
  it. **Do not describe `getLicense`/`getMachine` as scoped** — the Javadoc on both says so
  explicitly for that reason.
- **The release resource is camelCase, alone in this API.** `ReleaseAttributes` carries
  `#[serde(rename_all = "camelCase")]`, which no other serializer does, so the owning product
  arrives as `productId`, not `product_id`. Reading the house style yields `null` and nothing else
  complains. The two timestamps are renamed individually on top of that and stay
  `created`/`updated`. `EndpointModelsTest` pins both halves.
- **`GET /v1/health` is not under the account prefix and is not JSON:API.** It answers a flat
  `{status, version, uptime_secs}`, so it must not go through the envelope decoder. Reaching it at
  all needed `Transport` to be able to build a URL without `/v1/accounts/{accountId}` — that
  unconditional prefix, not the server, is why no SDK in this fleet could call it. Diagnostic
  value: it is exempt from both the auth gate and the host-header check, so if every other call is
  answering `403` "The Host header does not match any configured host" and this one succeeds, the
  fault is `TAMGA_ALLOWED_HOSTS`, not the credential. The converse does not hold.
- **Nothing reaps process rows, so `deleteProcess` is not optional.** The server's reaper for
  expired processes is dead code, so a row created by `createProcess` outlives the process it
  describes and keeps counting against `TOO_MANY_PROCESSES`. An application that registers a
  process per run and never deletes one accumulates rows until activation fails on a limit no
  running process is using. `ProcessHeartbeatScheduler.dispose()` pairs stop-and-delete;
  `close()` deliberately does not delete, because it runs implicitly at the end of a
  try-with-resources block and a scoped block must not silently destroy server state.
- **`Component` and `Process` responses ARE JSON:API-enveloped** — `{"data":{"type","id",
  "attributes":{…}}}` — even though their *request* bodies are flat. tamga-dotnet deserialized
  those bodies straight into its model and returned empty ids and fingerprints on every call, with
  its own fixtures encoding the wrong shape so CI stayed green. This SDK decodes them through
  `Component.fromResourceNode`/`Process.fromResourceNode`, which read `id` off the resource and
  the rest off `attributes`, and its fixtures carry the enveloped shape and assert real values —
  so a regression to flat decoding fails the tests rather than passing quietly. Verified, not
  assumed; do not "simplify" either decode path.

## Hardware fingerprint detection (`fingerprint/`, tamga-hw-v1)

The normative contract is `../docs/plans/2026-12-02-hardware-fingerprint/README.md`; the shared
vectors are copied, never regenerated here, into `src/test/resources/hardware-fingerprint-vectors`
(see its `PROVENANCE.md`). `model/Fingerprint` is unchanged and still reads no hardware: detection
is a separate class that ends in the same `Fingerprint` compute with the `tamga-hw-v1` components.

- **JNA is optional and must never be linked.** Only `JnaWindowsApi` and `JnaMacApi` may name a
  `com.sun.jna` class, and they are reached only through `JnaSupport`'s reflective load; a test
  scans the class files and fails on any other link. Gradle publishes JNA through a feature variant
  (`registerFeature("jna")`), which is what puts `<optional>true</optional>` in the POM. Do not
  turn it into `compileOnly` (the POM would name nothing) or `implementation` (every consumer would
  inherit it). `testWithoutJna` runs the fingerprint package with the jars filtered off the
  classpath and asserts it really did.
- **The native seam returns raw buffers.** `WindowsApi`/`MacApi` give back bytes and strings; every
  parser, bounds check and normaliser is plain Java that runs on every OS. Keep new logic on the
  Java side of that seam so it is covered on Linux.
- **No raw value in any message.** `SourceFailure`, `NoUsableSourceException` and
  `HardwareFingerprint.toString()` carry labels, reasons and OS error codes only. A JNA load error
  is replaced by a constant hint on purpose.
- **`os-machine-id` is opt-in, including when pinned.** Pinning it without
  `allowOsInstallIds(true)`, an empty pin, and a repeated pin are `IllegalArgumentException`s.
- **The `fingerprint` metadata key is reserved.** `FingerprintMetadata.merge` refuses a caller's own;
  `activateMachine` describes a string fingerprint as `{"scheme": "custom"}` before any request.
- **The server rates the fingerprint; the SDK only reads the rating** (tamga-api 0.5.2). `Machine`
  carries `fingerprintScheme()`, `fingerprintSource()`, `fingerprintStrength()` and
  `fingerprintBelowMinimum()`; `Policy.fingerprintMinStrength()`; and
  `MachineListOptions.fingerprintStrengths(List)` sends ONE comma-separated
  `filter[fingerprint_strength]` (empty or null sends nothing). `model.FingerprintStrength` is the
  **server's** upper-case spelling (`HARDWARE`, `HARDWARE_WEAK`, `OS_INSTALL`, `CUSTOM`,
  `UNREPORTED`), a final class and not an enum so an unknown level keeps its string
  (`isKnown()` false); it is not `fingerprint.Strength`, the lower-case label this SDK *claims* in
  `metadata.fingerprint` (the server ignores that claim). Absent attributes (older server, a
  `.machine` issued before it) decode to `UNREPORTED` / `null` / `false`; the policy minimum is
  `null` when absent. No ordering on purpose: `fingerprintBelowMinimum()` is the server's verdict
  against the policy's *current* minimum and only flags. The `.machine` signature covers the `enc`
  string bytes and the proof is rebuilt from account/machine/fingerprint/dataset, neither from a
  re-serialised `Machine`, so adding fields cannot change what verifies. `Machine` is a class with
  package-private constructors, so the new members are additive (no `record` involved).

## Offline binding and response signing (2026-11 hardening)

One account has one signing key set shared by every product it sells, so a valid signature proves
only "some license of this account". The contract lives in
`../docs/plans/2026-11-30-security-hardening/00-common-contract.md`; the SDK side is:

- **`LicenseVerifyOptions` / `MachineVerifyOptions`** carry what an application requires (product,
  policy, encryption, expiry, license state, entitlements, clock). The check order is fixed and
  documented on `LicenseFile.verifyWithClaims(SigningKeySet, String, LicenseVerifyOptions)`.
  `enforceLicenseState` defaults to **true**, so the old overloads now refuse a suspended or
  expired license. Plain `.lic` key compare, plain `.machine` fingerprint compare and the `iat`
  future check are always on and not options.
- **Check order**: signature, encryption, decode, shape, key compare, product/policy, exp/iat,
  license state, entitlements. Product/policy errors never carry the license.
- **A verified `.lic` must carry `policy_id` and `product_id`, and a verified `.machine` must carry
  `license_id` and `policy_id`** at EVERY verify entry point (payload error otherwise, never a
  pass). Tests build fully formed files with their own signer (`OfflineFiles`, `CheckoutFixture`),
  and the server's licence and machine vectors carry every attribute the real resources serialize,
  so `MlDsaVectorsTest` runs them through the full verify path (signature, claims, fingerprint,
  required ids), not only the signature step.
- **Response signing** (`TamgaClient.Builder.responseSigning`) lives in `Transport` and
  `checkout/ResponseSignatureVerifier`; the shared vectors are in
  `src/test/resources/vectors/response-signature.json` (version 4, 11 cases, body envelope:
  replace byte-for-byte, never hand-edit). The signature travels in the `meta.signed` envelope, so
  `Transport` no longer forces `Accept-Encoding: identity` — a transport-level gzip does not change
  the base64 bytes the digest covers. The body digest is `sha-512`, in both the response and the
  `"content-digest";req` line. A body that is an envelope and fails is an error even when
  signatures are not required. The
  signature also covers the request body: `Transport.Sent` keeps the exact bytes it sent, a body
  means the five-component `Signature-Input` and a `"content-digest";req` base line recomputed from
  those bytes, no body means the four-component form, and the wrong form is
  `RESPONSE_SIGNATURE_INVALID`. Serialise a request body once; never compress it. A quick-validate
  reply is flat, so its timestamp is read from a top-level `ts` when there is no `meta.ts`, and a
  pinned or scoped client must use `validateById`, not `quickValidate`.
- **The scope assertion is fail-closed**: under `scope.product`/`scope.policy` a 2xx reply whose
  `product_id`/`policy_id` is absent OR different is `*_SCOPE_MISMATCH`. Entitlement matching in
  `requiredEntitlements` is exact and case-sensitive.
- **A failed rollback is `TamgaActivationRollbackFailedException`** (`ACTIVATION_ROLLBACK_FAILED`),
  not a flag on the refusal.
- **Trust anchor.** A key set fetched at runtime is only trustworthy in a backend the vendor
  controls; an installed application verifies only against keys compiled into its build and never
  merges fetched keys into that set. Do not write advice to "refetch the key set" on a signature
  failure aimed at client applications.
- **`activateMachine` refuses every verdict but `VALID`** (and `HEARTBEAT_NOT_STARTED`, which a
  machine created a moment ago cannot avoid). A failed rollback delete is carried on the exception.
- **Credentials never print**: every `AuthTransport` is a `CredentialAuth`; keep `toString()`
  redacted when adding a transport or model with a secret.

## Testing

- **JUnit 5 + AssertJ**, run via `useJUnitPlatform()`. `src/test/java/sh/tamga/sdk/` mirrors
  `src/main/java/sh/tamga/sdk/` package-for-package. Mockito is declared as a dependency but is
  still not used by any test, and that is deliberate: the crypto/checkout/proof suites use real
  generated keys and signatures, and the client/transport suites run against a real loopback
  `MockWebServer` rather than a mocked round-tripper — mirroring how `tamga-go` tests against
  `net/http/httptest`. Header construction, URL escaping and retry behaviour are only meaningful
  when something actually parses the bytes.
- CI gates on **80% instruction coverage** via `jacocoTestCoverageVerification` (wired in
  `build.gradle.kts`, `violationRules { rule { limit { minimum = 0.80 } } }`) — a failing coverage
  gate fails the job the same way a failing test does. Run `./gradlew check` locally before
  pushing.
- Static analysis (Checkstyle: Google Java Style via `config/checkstyle/google_checks.xml`;
  SpotBugs: default effort/threshold) runs **before** the test/coverage steps in CI so lint
  failures short-circuit the more expensive build.
- CI matrix is **Temurin 17/21 × ubuntu/macos/windows-latest**. Pure Java throughout (no native
  build step), but genuinely exercises platform differences that matter here: default charset
  (`build.gradle.kts` sets `options.encoding = "UTF-8"` explicitly for exactly this reason — a
  `.java` file with literal non-ASCII source characters would otherwise risk misreading on
  Windows), temp files, and line endings.

## Critical Dependency Notes

- **BouncyCastle (`bcprov-jdk18on`, pinned at 1.87) is the one crypto dependency, for ML-DSA-87
  only.** It is an `api` dependency used through its lightweight classes (`MLDSASigner`,
  `MLDSAPublicKeyParameters`, `ParametersWithContext`), never as a JCA provider. Switch to the
  JDK's provider only once a released JDK exposes a public FIPS 204 context-string API (tracked as
  JDK-8351351) and the floor can rise to it. AES-256-GCM and HKDF-SHA256 are JDK built-ins.
- **Gradle/Checkstyle version coupling is tighter than it looks.** Checkstyle's Ant task is
  compiled against a specific minimum JRE class-file version per major release — Checkstyle 13.x
  requires a JDK 21+ *runtime* to execute (independent of what bytecode level it lints), which
  fails outright under this repo's Temurin 17 build toolchain with "compiled by a more recent
  version of the Java Runtime". `checkstyle.toolVersion` is pinned to **12.3.1** in
  `build.gradle.kts` for exactly this reason — verified locally, not a guess. Don't bump it past
  the 12.x line without also reconsidering the JDK 17 toolchain pin (or bumping both together
  deliberately). The Gradle wrapper itself is pinned to **9.9.3**, well above the minimum
  needed for `com.vanniktech.maven.publish` 0.37.0's Maven-publish integration (an older 8.11.x
  wrapper fails at configuration time with `Unresolved reference` / missing `ProjectLayout` APIs)
  — bumping the `vanniktech` plugin version may require bumping the wrapper again; check both
  together, not the plugin alone.
- **`com.vanniktech.maven.publish`'s `publishToMavenCentral()` takes no argument** on the pinned
  0.37.0. Older docs/examples show `publishToMavenCentral(SonatypeHost.CENTRAL_PORTAL)` — that
  enum was removed once the plugin dropped legacy-OSSRH support and defaulted fully to the Central
  Publisher Portal. Do not reintroduce a `SonatypeHost` argument; it will fail to resolve.
- **Google Java Style is 2-space indent, not 4.** `config/checkstyle/google_checks.xml`'s
  `Indentation` module (`basicOffset=2`) is stricter than the informal Java default most
  contributors reach for — every `.java` file in this repo uses 2-space indent (`.editorconfig`
  enforces this per-extension; `.kt`/`.kts` stay at the conventional 4-space since Checkstyle never
  lints Kotlin). Checking this in an editor without EditorConfig support will silently reintroduce
  4-space indent and fail `checkstyleMain`/`checkstyleTest`. Also stricter than a typical Java
  project: Checkstyle's `AbbreviationAsWordInName` rejects 2+ consecutive capital letters in an
  identifier, including the common `...ForA<CapitalizedWord>...`/`...IsNotA<CapitalizedWord>...`
  shape a descriptive test-method name naturally produces (the standalone one-letter word "A"
  directly abuts the next word's capital with nothing lowercase between them) — drop the article
  rather than fight the rule (`verifyReturnsFalseForWrongKey`, not `...ForAWrongKey`). Also flags
  `\u` numeric escapes for anything but genuine control characters, and (a separate but related
  trap) **`\u` unicode-escape processing happens at the Java lexer level, before tokenization, in
  comments and string literals alike** — writing the literal 6 characters backslash-u-0-0-e-9 in
  a Javadoc comment describing an escape sequence is itself a compile error ("illegal unicode
  escape") if the 4 characters after `u` aren't valid hex, and other errors reported later in the
  same file can be phantom cascades from that one real syntax error, not independent bugs.
- **Bytecode target vs. build toolchain are deliberately different versions.** `sourceCompatibility`/
  `targetCompatibility` stay at Java 11 (consumers aren't forced onto a newer JVM) while the build toolchain is pinned to Temurin 17
  (Checkstyle 13.x's JDK 21+ runtime requirement noted above, and eventual Android/AGP tooling,
  both benefit from a newer build JDK without raising the floor for consumers). Don't "simplify"
  these into the same value.

## Branch & Commit Convention

Branches: `feat/*`, `fix/*`, `chore/*`, `refactor/*`, `docs/*`
Commits: [Conventional Commits](https://www.conventionalcommits.org/) format (`feat: …`, `fix: …`,
etc.) — `release-please` (release-type: `simple`) parses these directly to drive `CHANGELOG.md`
and cut tags; `com.palantir.git-version` then derives the actual build version from that tag at
build time (no hand-bumped version file anywhere in this repo). A commit that doesn't follow the
convention is invisible to the release automation, not just a style nit.

## Offline activation (`offline/`)

`sh.tamga.sdk.offline` implements module 21 (air-gapped activation); the contract is the Tamga
API's offline activation plan and its normative amendments (A1-A32). Facts that are easy to break:

- **Vectors are the server's, not ours.** `src/test/resources/offline-vectors/` is copied with `cp`
  (never regenerated, never `git show >`) from the API repository; `PROVENANCE.md` names the source
  commit and `OfflineVectorProvenanceTest` fails on a drifted file. The `offline-bundle-v1.json`
  key is public: never put it in a production key set.
- **Bytecode `--release 11`:** no records, no switch expressions, no text blocks.
- **One opaque `OFFLINE_BUNDLE_INVALID`** for every failure up to and including the signature
  check; never add detail to it.
- **Every state write is a read-modify-write inside `StateBackend.exclusive`**; `verifyInstalled`
  only raises the high-water mark on a freshly re-loaded record. The installed bundle is stored
  canonically, never as imported text. A path that already holds the lock never calls
  `exclusive` again (a backend need not be re-entrant: `OfflineActivatorNestedLockTest` uses one
  that is not, and `FileStateBackend.exclusive` throws `IllegalStateException` on re-entry), and `verifyInstalled` reports an installed bundle replaced twice in one call as a
  retryable `STATE_BACKEND` ("call again"), never `STATE_MISSING`.
- **A bundle import voids that machine's receipts (A40).** `importBundleLocked` removes every
  pending deactivation receipt whose `machineId` equals the bundle's, inside the import's
  own `exclusive` section, never by calling a helper that locks again. A test that keeps several
  receipts outstanding must give each install its own machine id (`Fixture.installOnMachine`).
- **The default state file is `offline-state-java-v1.bin`** (`FileStateBackend.FILE_NAME`; one name
  per SDK, A43). The key derivation and AAD are unchanged. The lock file keeps its name.
- **Local build failures are `OFFLINE_REQUEST_TOO_LARGE` (over 1536 bytes) or
  `OFFLINE_CONFIG_INVALID` (A47), never the server's `OFFLINE_REQUEST_INVALID`.**
- **Never write a `\uXXXX` escape in a test** (checkstyle `AvoidEscapedUnicodeCharacters`): use
  `Character.toChars` helpers.
