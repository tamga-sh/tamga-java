# sh.tamga:tamga-sdk

[![Maven Central](https://img.shields.io/maven-central/v/sh.tamga/tamga-sdk)](https://central.sonatype.com/artifact/sh.tamga/tamga-sdk)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Official Java SDK for Tamga. Integrate license activation, offline verification, and machine
management into your Java applications.

Two independent surfaces, either of which can be used without the other:

- **`TamgaClient`** talks to the API — validation, activation, checkout, heartbeats, components,
  processes and entitlements. Twenty endpoints, seven auth transports, and automatic handling of
  HTTP 429.
- **`checkout/` and `proof/`** verify `.lic` and `.machine` files and offline proofs with **no
  network access at all**, once your account's public key is embedded in the application.

## Install

Requires Java 11 or newer. The published bytecode target is Java 11; the build toolchain is
Temurin 17. The one runtime dependency besides OkHttp and Jackson is BouncyCastle
(`org.bouncycastle:bcprov-jdk18on`), which verifies ML-DSA-87; see
[Migrating to ML-DSA-87](#migrating-to-ml-dsa-87-server-060-and-newer) for why.

<!-- x-release-please-start-version -->
```kotlin
// build.gradle.kts
dependencies {
    implementation("sh.tamga:tamga-sdk:1.11.0")
}
```

```groovy
// build.gradle
dependencies {
    implementation "sh.tamga:tamga-sdk:1.11.0"
}
```

```xml
<!-- pom.xml -->
<dependency>
  <groupId>sh.tamga</groupId>
  <artifactId>tamga-sdk</artifactId>
  <version>1.11.0</version>
</dependency>
```
<!-- x-release-please-end -->

## Migrating to ML-DSA-87 (server 0.6.0 and newer)

Tamga API 0.6.0 signs everything — licence files, machine files, offline proofs and signed
validation responses — with **ML-DSA-87** (FIPS 204, pure), each format under its own FIPS 204
context string. Ed25519, ECDSA and RSA were removed with no transition period, and this SDK
verifies ML-DSA-87 only, with no fallback and no legacy mode.

- **Minimum server version: 0.6.0.** Against an older server nothing offline verifies.
- **Minimum Java version: unchanged, 11.** The verifier is BouncyCastle 1.87's lightweight
  `MLDSASigner` with `ParametersWithContext` (never registered as a JCA provider). The JDK's own
  ML-DSA (JDK 24 and newer) offers no public way to pass a context string, which every Tamga
  signature needs, so it cannot verify them; BouncyCastle's `jdk18on` line runs on Java 8+, so the
  floor did not have to move.
- **Embed the account's ML-DSA-87 public key.** It is the account's `mlDsa87PublicKey`, or
  `attributes.publicKey` of a `GET /v1/accounts/{accountId}/signing-keys` entry with
  `algorithm: "ml_dsa_87"` (`TamgaClient.listSigningKeys()`, vendor tooling only): standard base64
  of the 2614-byte `SubjectPublicKeyInfo`, about 3.5 KB of text, so ship it as a resource in your
  jar rather than as a string literal. The old Ed25519, ECDSA and RSA keys are refused by
  `SigningKeySet.ofPublicKeys`.
- **Files, proofs and signatures from before 0.6.0 no longer verify.** A `.lic` or `.machine`
  file with any other `alg` than `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87`, a `v1x0.` or `v2.`
  offline proof, and a validation response signed with `ed25519` or `ecdsa-p384-sha384` are each
  an error: check the file out again or request a new proof. Signed validation responses now carry
  the signature in the body (see [Signed validation responses](#signed-validation-responses)).
- **API changes since 1.8.0:**
  - added `crypto.MlDsa87` (with its `Context` enum) and `proof.OfflineProofV3`;
  - removed `crypto.Ed25519`, `crypto.Rsa`, `crypto.Ecdsa`, `proof.OfflineProof` (the RSA `v1x0.`
    proof) and `proof.OfflineProofV2` (the Ed25519 `v2.` proof);
  - `OfflineProofResult` has only `proof()`: `proofV2()` and the three-argument constructor are
    gone, as is the `meta.proof_v2` it read;
  - `SigningKey.ed25519(...)` / `ED25519_ALGORITHM` are now `SigningKey.mlDsa87(...)` /
    `ML_DSA_87_ALGORITHM` (`"ml_dsa_87"`);
  - `LicenseScheme` is `ML_DSA_87_SIGN` or `UNKNOWN`: a null or empty wire value means
    `ML_DSA_87_SIGN`, and anything else, including every removed scheme, is `UNKNOWN`, which no
    verifier accepts;
  - `SigningKeySet.verifiesWithAnyKey(message, signature)` takes a third argument, the
    `MlDsa87.Context` the caller is verifying;
  - `ResponseSignatureVerifier.verify` takes the response body (the envelope) instead of the three
    signature headers and returns the verified original body; `isSigned(input, signature)` is
    replaced by `isSignedEnvelope(body)`;
  - `TamgaCheckoutException.SigningKeyNotPublishedException` is removed: every account publishes
    an ML-DSA-87 key from creation;
  - `TamgaCheckoutException.UnknownSigningKeyException` is removed. When no trusted key verifies a
    file or proof the result is always `SignatureVerificationException`, whose message and
    `trustedKeyIds()` name the key set's own ids: a file whose signature fails is never decoded,
    decrypted or parsed, not even to read the `kid` it claims. A genuine file signed by a key your
    set lacks therefore fails the same way as a forgery;
  - `SigningKeySet.of(...)` computes each key's id from its public key and skips an entry whose
    served `id` differs (listed in `skippedKeyIds()` and `mismatchedKeyIds()`); lookups use the
    computed id;
  - a signed validation response is accepted only under a live key: status exactly `"active"`
    and no `retired` time (`SigningKey.isLive()`); a retired, missing or unknown status is refused.
    Pinned keys count as live, and files and proofs still verify under every key in the set;
  - a `null` license key (`LicenseFile`) or machine fingerprint (`MachineFile`) is refused with
    `LicenseKeyRequiredException` / `FingerprintRequiredException` instead of skipping the binding,
    a `null` PEM is an `OfflineFileFormatException`, and a negative clock or proof `maxAge` is
    refused;
  - offline files, their payloads and proofs are parsed strictly: a duplicated key, trailing
    data, `NaN`/`Infinity`, an out-of-range number, or a signed `iat`/`exp` that is not a
    non-negative integer is an `OfflineFileFormatException`. A certificate parse error no longer
    quotes the file's text in its message.

### Context strings

Every signature is made under the context of its format, and verified under the context of what
the caller asked to verify — never one read from the input. `LicenseFile` uses the licence-file
context, `MachineFile` the machine-file one, and so on; a certificate whose `BEGIN` line names
another kind is refused, and relabelling it does not help, because its signature was made under
the other context.

| Format | FIPS 204 context (ASCII, no terminator) |
|---|---|
| Licence file (`.lic`) | `tamga/license-file/v1` |
| Machine file (`.machine`) | `tamga/machine-file/v1` |
| Offline proof (`v3.`) | `tamga/offline-proof/v3` |
| Signed validation response | `tamga/validation-response/v1` |

Public keys are 2614 bytes, signatures exactly 4627 bytes, and a key's `kid` is the lower-case hex
of the first eight bytes of SHA-384 over its SPKI DER.

## Quickstart

### Validating against the API

```java
import sh.tamga.sdk.AuthTransport;
import sh.tamga.sdk.TamgaClient;
import sh.tamga.sdk.model.ValidationCode;
import sh.tamga.sdk.model.ValidationResult;

TamgaClient client = TamgaClient.builder("YOUR-ACCOUNT-ID")
    .auth(AuthTransport.licenseKey(licenseKey))
    .productId(productId)  // an account's keys serve every product it sells: pin yours
    .build();

ValidationResult result = client.validateByKey(licenseKey);
if (!result.valid()) {
  // Branch on code, never on detail: detail is human text that may be reworded.
  if (result.meta().code() == ValidationCode.EXPIRED) {
    promptForRenewal();
  }
}
```

Activating a machine. Any validation verdict short of `VALID` refuses the activation and the
machine just created is deleted before the exception is thrown, so no seat is left consumed. An
over-limit license is reported the same way whether the server refuses the create outright or lets
it through and reports the limit at validation. The one exception is `HEARTBEAT_NOT_STARTED`: a
machine created a moment ago cannot have pinged yet, so a policy that requires heartbeats says so
for every first activation, and that verdict is not a refusal. If the cleanup delete itself fails,
`TamgaActivationRollbackFailedException` (`ACTIVATION_ROLLBACK_FAILED`) carries both the refusal and
the delete failure:

```java
import sh.tamga.sdk.HeartbeatScheduler;
import sh.tamga.sdk.error.TamgaActivationRejectedException;
import sh.tamga.sdk.error.TamgaActivationRollbackFailedException;
import sh.tamga.sdk.error.TamgaApiException;
import sh.tamga.sdk.error.TamgaMachineOverLimitException;
import sh.tamga.sdk.model.ActivationResult;
import sh.tamga.sdk.model.CreateMachineOptions;
import sh.tamga.sdk.model.HeartbeatStatus;

try {
  ActivationResult activation = client.activateMachine(
      CreateMachineOptions.of(fingerprint, licenseId).withHostname("build-box"), null);

  HeartbeatScheduler scheduler = HeartbeatScheduler.builder(client, activation.machine().id())
      .onTick((machine, error) -> {
        // DEAD only means the last ping was older than the window. The row and its seat are
        // still there, and this ping just revived the machine -- so keep pinging through it.
        if (machine != null && machine.heartbeatStatus() == HeartbeatStatus.DEAD) {
          logStaleHeartbeat();
        }
        // A 404 from the ping is the only signal the row is really gone. Re-activate off that.
        if (error instanceof TamgaApiException.NotFoundException) {
          reactivate();
        }
      })
      .build();
  scheduler.start();
} catch (TamgaMachineOverLimitException e) {
  // No machine row survives, whichever of the two limit checks fired. The meta says which limit
  // was hit, always in validation-code terms; e.rolledBack() says whether one had to be deleted.
  showSeatLimitMessage(e.validationMeta().code());
} catch (TamgaActivationRejectedException e) {
  // Suspended, expired, another product or policy, a missing entitlement... e.code() says which.
  // The machine was removed.
  showRefusal(e.code());
} catch (TamgaActivationRollbackFailedException e) {
  // ACTIVATION_ROLLBACK_FAILED: refused AND the cleanup delete failed. e.code() is the refusal,
  // e.rollbackFailure() says why the delete failed, and e.machine() names the row that may still
  // hold a seat.
  showRefusal(e.code());
  retryDelete(e.machine());
} catch (TamgaActivationValidationException e) {
  // The machine was created but could not be validated — a network blip, say.
  // It still exists, so retry validation or clean it up.
  client.deleteMachine(e.machine().id());
}
```

**Deactivating a machine with a licence key can be refused.** `client.deleteMachine(id)` made with a
licence-key credential hands a seat back, and a policy with `max_transfers_per_year` set refuses the
handback that would exceed it: `422 TRANSFER_LIMIT_EXCEEDED` (`0` refuses every licence-key
deactivation; vendor credentials are never counted). It arrives as a `TamgaApiException` whose
`code()` is `"TRANSFER_LIMIT_EXCEEDED"`; nothing in the client catches or retries it, so match on the
code and tell the user the seat stays in use. The cleanup delete in the activation rollback above
reports the same failure through `rollbackFailure()` instead of hiding it; the server does not
count the deletion of a machine that was never used and is under 15 minutes old as a transfer, so
that rollback does not spend one.

Re-activating on a later launch, with the ping interval sized from the policy rather than the
600-second fallback:

```java
import sh.tamga.sdk.model.ActivationOptions;
import sh.tamga.sdk.model.Policy;

// A fingerprint is stable, so every launch after the first would otherwise get
// 409 FINGERPRINT_TAKEN. This resolves that to the machine already registered.
ActivationResult activation = client.activateMachine(
    CreateMachineOptions.of(fingerprint, licenseId),
    null,
    ActivationOptions.defaults().reuseTakenFingerprint(true));

// getLicensePolicy, not getPolicy: the standalone policy route needs a permission a
// license key does not hold. `policy(...)` sets the interval to a third of the window.
Policy policy = client.getLicensePolicy(licenseId);
HeartbeatScheduler scheduler = HeartbeatScheduler.builder(client, activation.machine().id())
    .policy(policy)
    .build();
scheduler.start();
```

Checking for an update. `204` means two different things server-side and the client cannot tell
them apart, so report the negative case as "nothing available to you", not "you are up to date":

```java
import sh.tamga.sdk.model.UpgradeCheckOptions;
import sh.tamga.sdk.model.UpgradeCheckResult;

// Without a constraint the server offers patch releases only (~x.y.z).
UpgradeCheckResult upgrade = client.checkForUpgrade(
    UpgradeCheckOptions.of(productId, "darwin", "dmg", currentVersion, "stable")
        .withConstraint(">=1.0.0"));

if (upgrade.updateOffered()) {
  offerUpdate(upgrade.release().version());
}
```

Send the version without a `v` prefix (`422 INVALID_VERSION`). For container images use the file
type `oci` and a platform `os[/arch[/variant]]`; `withPackageKey` narrows the check to one package:

```java
UpgradeCheckResult image = client.checkForUpgrade(
    UpgradeCheckOptions.of(productId, "linux/amd64", "oci", currentVersion, "stable")
        .withPackageKey("my-app")
        .withConstraint(">=1.0.0"));
```

Listing releases. A license sees only the releases it may reach, and `total()` counts only those:

```java
import sh.tamga.sdk.model.OffsetPage;
import sh.tamga.sdk.model.Release;
import sh.tamga.sdk.model.ReleaseListOptions;

OffsetPage<Release> releases = client.listReleases(
    ReleaseListOptions.defaults().productId(productId).channel("stable").size(20));
Release first = client.getRelease(releases.items().get(0).id());
```

Fetching the build itself. The upgrade check hands back a release, not bytes; the bytes are its
artifacts:

```java
import java.nio.file.Paths;
import java.time.Duration;
import sh.tamga.sdk.model.Artifact;
import sh.tamga.sdk.model.ArtifactDownload;
import sh.tamga.sdk.model.ListOptions;

for (Artifact artifact : client.listArtifacts(upgrade.release().id(), ListOptions.defaults())
    .items()) {
  if (!"darwin".equals(artifact.platform()) || !"arm64".equals(artifact.arch())
      || !"UPLOADED".equals(artifact.status())) {
    continue;
  }
  ArtifactDownload download = client.downloadArtifactToFile(
      artifact.id(), Paths.get("update.dmg"), Duration.ofMinutes(30));
  break;
}
```

`downloadArtifactToFile` streams to a temporary file beside the target and moves it into place only
after the bytes match the published `filesize` and `checksum` (SHA-256, SHA-384 or SHA-512, hex or
base64). A mismatch, a missing checksum, or one this SDK cannot verify throws
`TamgaArtifactIntegrityException`; an existing file at the target is left as it was and no partial
file stays behind. `downloadArtifact(id, outputStream)` does the same checks into a stream of yours,
but the bytes are written before the checksum is known, so discard them when it throws. A redirect
from the storage host is an error. A download URL for a license key or an anonymous caller is valid
for at most 300 seconds; vendor and product tokens may ask for up to a week. A checksum proves the
bytes are the ones uploaded, not who built them: it comes from the same API as the URL.

The storage request carries no API credential, and drops the interceptors, cookie jar and
authenticator of a client you supplied; proxy and TLS settings are kept. It has no whole-call
deadline, only the client's idle read timeout.

If you want to fetch the bytes yourself, `requestArtifactDownload(id, ttl)` returns the artifact with
`redirectUrl()` populated and fetches nothing. **Send no credentials to `redirectUrl()`.** It points
at object storage, not at the API, and its presigned query string is the whole authorisation.

The route's own default is a `303 See Other` to that URL, which this SDK never takes: it asks for
`?redirect=false` and hands you the URL instead, and the client it builds refuses redirects
outright. Two measured reasons, either one sufficient:

- **Credentials survive the hop, and which one depends on the origin.** Probed against okhttp
  5.4.0 with both credential kinds on one request: on a *cross-origin* redirect OkHttp strips
  `Authorization` — where bearer, basic and licence-key auth all live — but replays a `Cookie`
  header set directly on the request, which is how the session-cookie transport sends its
  credential. On a *same-origin* redirect it carries both, licence key included, and a server with
  an `s3_endpoint` and path-style addressing serves storage from the API's own origin. This is
  OkHttp's behaviour, not a portable one.
- **Following it buffers the file.** The redirect target is the artifact itself, and the transport
  reads responses into memory under a 32 MiB ceiling while the server accepts uploads up to 1 GiB.
  This one holds regardless of where storage lives.

`redirectUrl` is checked before you get it: absent, relative, or carrying any scheme but
`http`/`https`, it is refused with a `TamgaTransportException` rather than returned. The server
chooses that value and you would hand it straight to an HTTP client, so "it parsed" is not the test
that matters.

Your own fetch: both Java clients were measured, with both credential kinds on one request and the
first leg asserted so "absent" means stripped rather than never sent.

| followed redirect | okhttp 5.4.0 | `java.net.http.HttpClient` (JDK 17) |
|---|---|---|
| cross-origin | `Authorization` stripped, **`Cookie` forwarded** | both stripped |
| same-origin | both forwarded | both forwarded |

The two disagree on the cross-origin case, so which client you fetch with changes what leaks — and
they agree that a **same-origin** redirect forwards everything. Send no credentials and the
question does not arise.

A `403` here is not necessarily a credential problem: the handler enforces the owning release's
read gate as well as the `artifact.download` permission, so a product on the `CLOSED` distribution
strategy refuses a licence key that genuinely holds the permission. Suspension, expiry and missing
entitlements land on the same status with the same generic `FORBIDDEN` code.

**Note:** this SDK does not decide what your machine fingerprint is made of, and embeds no account
public key.
Producing a stable, device-specific fingerprint and deciding your grace-period and enforcement
policy remain application concerns — see [Known gaps](#known-gaps).

### Entitlements and meters

Every entitlement now carries a `kind`: `FLAG` is the boolean grant entitlements have always been;
`METER` is a named, per-license counter with its own cap, replacing the old single, global
`uses`/`max_uses` counter — a license can hold several meters (`"requests"`, `"exports"`, ...),
each tracked independently. `maxValue()`/`currentValue()` are meaningful only for a `METER`, and
only on the license-scoped listing (`listEntitlements`/`getEntitlement`); the policy-scoped listing
carries `maxValue()` alone:

```java
import sh.tamga.sdk.error.TamgaMeterLimitExceededException;
import sh.tamga.sdk.model.Entitlement;

Entitlement requests = client.getEntitlement(licenseId, entitlementId);
if (requests.kind() == Entitlement.Kind.METER) {
  System.out.printf("%d / %s used%n", requests.currentValue(),
      requests.maxValue() == null ? "unlimited" : requests.maxValue());
}

try {
  // Requires the entitlement to be directly attached to this license -- one only inherited via
  // the policy has no counter row and answers 404 here. Omit the count to increment by 1.
  Entitlement updated = client.incrementEntitlementUsage(licenseId, entitlementId);
  render(updated.currentValue());
} catch (TamgaMeterLimitExceededException e) {
  // current_value + increment > max_value. e.entitlementId() names which meter hit its cap.
  denyRequest(e.entitlementId());
}

// decrement/reset are floor-at-zero and never raise the limit exception.
client.decrementEntitlementUsage(licenseId, entitlementId);
client.resetEntitlementUsage(licenseId, entitlementId);
```

### Verifying an offline file

Verify and decrypt an offline `.lic` file that was checked out earlier. Verification fails closed:
a bad signature, a wrong license key, a malformed envelope, an expired or suspended license and a
file issued for another product each throw a distinct `TamgaCheckoutException` subtype rather than
returning a partially-trusted result. See [Secure integration checklist](#secure-integration-checklist)
for the options a real application should set.

```java
import sh.tamga.sdk.checkout.LicenseFile;
import sh.tamga.sdk.checkout.LicenseVerifyOptions;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.checkout.VerifiedLicenseFile;
import sh.tamga.sdk.error.TamgaCheckoutException;

// Public keys compiled into the build: standard base64 of the 2614-byte ML-DSA-87 SPKI DER.
SigningKeySet keys = SigningKeySet.ofPublicKeys(CURRENT_PUBLIC_KEY, PREVIOUS_PUBLIC_KEY);

LicenseVerifyOptions options = LicenseVerifyOptions.builder()
    .expectedProductId(PRODUCT_ID)
    .requireEncrypted(true)
    .requireExpiry(true)
    .build();

try {
  VerifiedLicenseFile verified =
      LicenseFile.parse(pem).verifyAndDecrypt(keys, licenseKey, options);
  System.out.println("license " + verified.license().id());
} catch (TamgaCheckoutException.LicenseSuspendedException e) {
  // Authentic and suspended. e.license() carries the signed contents, e.g. for a grace period.
} catch (TamgaCheckoutException.LicenseExpiredException e) {
  // The license's own expiry has passed. e.license() / e.claims() are verified.
} catch (TamgaCheckoutException.LicenseFileExpiredException e) {
  // The file's exp passed: check out a fresh one. e.expiresAt() says when.
} catch (TamgaCheckoutException.ProductMismatchException e) {
  // A genuine file of another product of the same account: refuse it.
} catch (TamgaCheckoutException.SignatureVerificationException e) {
  // Forged or corrupted.
} catch (TamgaCheckoutException e) {
  System.out.println("rejected: " + e.errorCode() + " " + e.getMessage());
}
```

## Secure integration checklist

An account has **one** signing key set, shared by every product it sells, so a valid signature says
only that *some* license of the account was issued. Everything else you depend on has to be asked
for. This is the minimal correct integration:

```java
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import sh.tamga.sdk.AuthTransport;
import sh.tamga.sdk.TamgaClient;
import sh.tamga.sdk.checkout.LicenseVerifyOptions;
import sh.tamga.sdk.checkout.OfflineCheckout;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.checkout.VerifiedLicenseAndMachine;
import sh.tamga.sdk.proof.OfflineProofV3;

/** The README's secure-integration example, kept compiling. */
public final class SecureIntegration {

  private static final String ACCOUNT_ID = "YOUR-ACCOUNT-ID";
  private static final String PRODUCT_ID = "YOUR-PRODUCT-ID";

  // Your account's ML-DSA-87 public keys, as GET /signing-keys publishes them: standard base64 of
  // the 2614-byte SubjectPublicKeyInfo, about 3.5 KB each, so they ship as resources in your jar
  // (this repository's copies are the shared test keys -- replace them).
  private static final String CURRENT_KEY = bundledKey("/tamga-signing-keys/current.pub");
  private static final String PREVIOUS_KEY = bundledKey("/tamga-signing-keys/previous.pub");

  // 1. Public keys compiled into the build. Never fetched at runtime and never merged with
  //    fetched keys. Ship the next key in a release before the account rotates, and keep the
  //    retired ones in the set.
  private static final SigningKeySet TRUSTED_KEYS =
      SigningKeySet.ofPublicKeys(CURRENT_KEY, PREVIOUS_KEY);

  // 3 and 4. A client pinned to this product that refuses unsigned or forged verdicts.
  static TamgaClient client(String licenseKey) {
    return TamgaClient.builder(ACCOUNT_ID)
        .auth(AuthTransport.licenseKey(licenseKey))
        .productId(PRODUCT_ID)
        .responseSigning(TRUSTED_KEYS, true)
        .build();
  }

  // 2 and 5. One call for the pair, with the options that matter. Entitlements are gated on the
  //          signed list, never on the unsigned `included` section.
  static VerifiedLicenseAndMachine verifyOffline(String licensePem, String machinePem,
      String licenseKey, String fingerprint, long trustedUnixSeconds) {
    LicenseVerifyOptions options = LicenseVerifyOptions.builder()
        .expectedProductId(PRODUCT_ID)
        .requireEncrypted(true)
        .requireExpiry(true)
        .requiredEntitlements(Arrays.asList("EXPORT"))
        .nowUnixSeconds(trustedUnixSeconds)
        .build();
    return OfflineCheckout.verifyLicenseAndMachine(
        licensePem, machinePem, licenseKey, fingerprint, TRUSTED_KEYS, options);
  }

  // 6. A proof is only as fresh as the nonce you asked it to carry and the age you accept.
  static void verifyProof(String proof, String machineId, String fingerprint, String licenseId,
      String nonce, long trustedUnixSeconds) {
    Map<String, Object> challenge = Collections.<String, Object>singletonMap("nonce", nonce);
    OfflineProofV3.verify(proof, TRUSTED_KEYS,
        OfflineProofV3.Expected.builder(ACCOUNT_ID, machineId, fingerprint)
            .licenseId(licenseId)
            .productId(PRODUCT_ID)
            .dataset(challenge)
            .build(),
        Duration.ofHours(24), trustedUnixSeconds);
  }

  private static String bundledKey(String resource) {
    try (InputStream in = SecureIntegration.class.getResourceAsStream(resource)) {
      if (in == null) {
        throw new IllegalStateException("Missing bundled signing key " + resource);
      }
      return new String(in.readAllBytes(), StandardCharsets.US_ASCII).trim();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private SecureIntegration() {
  }
}
```

What each part is for:

1. **Embedded public keys, never fetched at runtime.** A key set fetched at runtime is only
   trustworthy in a backend the vendor controls. An application installed on a customer's machine
   or site must verify only against keys compiled into your build, and must never merge fetched keys
   into that set: merging lets a rogue host, a TLS-intercepting proxy or an edited config inject an
   attacker's own key and sign any license. Handle rotation by shipping the new public key in a
   release *before* rotating, and keep retired keys in the set. (`TamgaClient.signingKeySet()` and
   `listSigningKeys()` exist for vendor tooling and backends; a license-key credential gets `403`
   from that route anyway.) A genuine file that fails with `SignatureVerificationException` in an
   installed application means it needs a release carrying the new key — not a refetch.
2. **`OfflineCheckout.verifyLicenseAndMachine`** verifies the pair together: the machine file must
   name the license file's license and policy and the caller's fingerprint, and
   `requireEncrypted` covers both. `expectedProductId` is what stops another product's genuine file
   from verifying; it is checked before the file's own expiry and state, so another product's
   expired file is a `PRODUCT_MISMATCH`, never a license for you to inspect. `requireExpiry`
   refuses a file that never lapses. Pass a trusted clock
   (`nowUnixSeconds` or `clock`) rather than relying on the user's.
3. **A product-pinned client.** `TamgaClient.Builder.productId` adds `scope.product` to every
   validation and rejects, client-side, a reply whose product or policy id is absent or different
   (`PRODUCT_SCOPE_MISMATCH`, `POLICY_SCOPE_MISMATCH`) even from a server that ignores `scope`.
   It cannot run on `quickValidate`, whose flat reply has no license to check and which takes no
   scope: a pinned or scoped client must use `validateById`.
4. **`responseSigning(keys, true)`.** The client asks for a signature with a fresh nonce on each
   validation call and refuses a reply that does not verify (see
   [Signed validation responses](#signed-validation-responses)). The signature also covers the exact
   request body the client sent (so a relay cannot strip `scope.fingerprint` or
   `scope.entitlements` and forward the unscoped verdict): a request with a body must be answered in
   the five-component form, one without (`quickValidate`) in the four-component form, and anything
   else is `RESPONSE_SIGNATURE_INVALID`. With `require` set an unsigned 2xx reply is
   `RESPONSE_SIGNATURE_MISSING`; without it, an unsigned reply is passed through unverified.
5. **Entitlements come from the signed list.** `requiredEntitlements` checks the file's signed
   `entitlements`; a file without the list fails closed (`ENTITLEMENTS_UNAVAILABLE`). Never gate on
   an `included` section, which is not signed.
6. **Offline proofs v3** are bound to a time, the license and the machine. Put a nonce of your own
   in `dataset` and require it back, and pass a `maxAge` (`OfflineProofV3.UNLIMITED` is an
   explicit choice, never a default).

Defaults that differ from earlier releases, all on by default: a plain `.lic` whose signed key is
not the one you supplied is `LICENSE_KEY_MISMATCH`; a `.machine` file whose fingerprint is not yours
is `FINGERPRINT_MISMATCH`; a suspended or expired license is refused
(`enforceLicenseState(false)` turns that off for a grace-period caller); a file issued in the
future is `FILE_NOT_YET_VALID`; checkout under a license key requests an encrypted file; and
`activateMachine` refuses any verdict but `VALID`.

## Signed validation responses

With `responseSigning(keys, require)` every validation call (`validateByKey`, `validateById`,
`quickValidate`, and the validation inside `activateMachine`) sends

```
Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="<32 random base64url characters>"
```

and a signed `2xx` reply keeps its status but comes back as a body-only envelope:

```json
{"meta":{"signed":{"body":"<std base64 of the original body>",
  "content_digest":"sha-512=:...:", "signature_input":"sig1=(...);...",
  "signature":"sig1=:<std base64 of the 4627-byte signature>:"}}}
```

There are no signature headers: a 4627-byte signature overflows a reverse proxy's default
response-header buffer, so it travels in the body. The client parses the envelope strictly — the
document must be exactly that shape, a duplicated or unknown member at any level is refused, and
`body` must be padded standard base64 — then checks, in order: the `signature_input` form (five
components when the request had a body, four when it had none), the nonce, the SHA-512 digest of
the decoded body, the ML-DSA-87 signature under `tamga/validation-response/v1` with **the key whose
`kid` equals `keyid` only** (no other key in the set is tried, and the key must be live: status
exactly `"active"` and no `retired` time, because a response is signed live by the account's
active key; a retired, missing or unknown status is refused), and that the signed `created` is
within 60 seconds of the body's own `ts`. Only then is the decoded original body handed on; any
failure is `RESPONSE_SIGNATURE_INVALID` and nothing of the reply is returned. With `require` set, a
`2xx` reply without an envelope is `RESPONSE_SIGNATURE_MISSING`; without it, such a reply is passed
through unverified — but an envelope that fails is always an error.

`ResponseSignatureVerifier.verify(keys, method, path, requestBody, nonce, status, envelope)` is the
same check for a caller holding a raw response; it returns the verified original body.

## Machine fingerprints

The server stores `fingerprint TEXT NOT NULL` — no length limit, no `CHECK`, no normalisation —
unique per `(license_id, fingerprint)`. Every SDK in this fleet sent your string byte-for-byte, so
`"ABC-123"`, `"abc-123"` and `" ABC-123 "` were three machines on three seats of one license. A
trailing newline off a config file or a shelled-out command is the usual way that happens.

`Fingerprint` combines caller-chosen components into one canonical string, identically in all eight
SDKs:

```java
import sh.tamga.sdk.model.Fingerprint;

String fingerprint = Fingerprint.builder()
    .add("machine-id", readMachineId())   // whatever your product decides identifies a machine
    .add("disk", diskSerial())
    .build();                             // 64 lowercase hex characters

client.activateMachine(CreateMachineOptions.of(fingerprint, licenseId), null);
```

**`Fingerprint` reads no hardware identifiers.** What identifies a machine is a product decision — a
cloned VM template shares its identifiers, a container has none, a replaced motherboard changes
them — so the components are yours and this only fixes how they are combined. If you would rather
not choose, [hardware detection](#hardware-fingerprints) is a separate, opt-in class that picks one
source for you.

The rule:

```
fingerprint = lowercase_hex(SHA-256(UTF-8(canonical)))
canonical   = "tamga-fingerprint-v1" US join(US, sort_bytewise(label + "=" + trimmed_value))
```

`US` is U+001F, one byte. The literal prefix is a domain separator, so a future v2 rule cannot
collide with v1 output.

- **Order does not matter** — components are sorted, so the order you add them in is your own
  convenience.
- **Whitespace is trimmed from values**, using the spec's ASCII set (space, tab, CR, LF, VT, FF).
  Not `String.trim()`, which strips everything at or below U+0020 and would swallow a leading NUL
  that must be *rejected*; not `String.strip()`, which strips Unicode whitespace that must survive.
- **Case is preserved.** Lowercasing a base64 or hex identifier corrupts it.
- **Values are not Unicode-normalised, deliberately.** The JDK has `java.text.Normalizer` and this
  does not call it: NFC needs a new dependency in Rust and Go, and ICU or hand-rolled tables in
  C11. A rule eight ports cannot implement identically would give one machine two fingerprints
  depending on which SDK the app was written in — silently consuming two seats. Normalise before
  calling if your values can arrive in more than one form.

Invalid input throws `IllegalArgumentException` and is never quietly repaired — stripping a control
character or de-duplicating a repeated label would map two different machines onto one seat, which
is the defect this exists to close. Labels must be non-empty ASCII printable (0x21–0x7E) excluding
`=`, and unique; values may be empty, may contain `=`, may be non-ASCII, and may contain no ASCII
control character once trimmed.

### Hardware fingerprints

`HardwareFingerprints` detects a fingerprint from the machine itself. It is additive: `Fingerprint`
above is unchanged and stays the way to send a fingerprint you chose.

```java
import java.util.UUID;
import java.util.function.Consumer;
import sh.tamga.sdk.TamgaClient;
import sh.tamga.sdk.fingerprint.HardwareFingerprint;
import sh.tamga.sdk.fingerprint.HardwareFingerprints;
import sh.tamga.sdk.fingerprint.NoUsableSourceException;
import sh.tamga.sdk.fingerprint.Source;
import sh.tamga.sdk.model.ActivationResult;

/** The README's hardware-fingerprint example, kept compiling. */
public final class HardwareFingerprintExample {

  private HardwareFingerprintExample() {
  }

  /** First activation: detect with the defaults, activate, and remember where it came from. */
  static ActivationResult firstActivation(TamgaClient client, String licenseId,
      Consumer<String> saveToConfig) {
    HardwareFingerprint fingerprint = client.detectFingerprint();
    ActivationResult result = client.activateMachine(fingerprint, licenseId, null);
    saveToConfig.accept(fingerprint.source().label());
    return result;
  }

  /** Every later launch: detect from the source you saved, so the source can never switch. */
  static HardwareFingerprint laterLaunch(UUID accountId, String savedLabel) {
    return HardwareFingerprints.detector(accountId)
        .sources(Source.fromLabel(savedLabel))
        .detect();
  }

  /** A root Linux service pins the SMBIOS UUID; the default order never reads it. */
  static HardwareFingerprint rootService(UUID accountId) {
    return HardwareFingerprints.detector(accountId)
        .sources(Source.SMBIOS_SYSTEM_UUID)
        .detect();
  }

  /** A container or an auto-scaled node has no hardware identity: say what identifies it. */
  static boolean hasHardwareIdentity(TamgaClient client) {
    try {
      client.detectFingerprint();
      return true;
    } catch (NoUsableSourceException e) {
      // e.failures() lists every source tried and why; use Fingerprint.builder() with a
      // deployment id instead.
      return false;
    }
  }
}
```

**Adopting detection on an installed base.** Nothing here changes a fingerprint that is already
registered, but sending a *different* value for an already-activated machine makes the server see a
new machine, take a second seat, and answer `MACHINE_LIMIT_EXCEEDED` on a full license. So:

1. **Existing installs keep their stored fingerprint.** Do not replace it with `detect()` output on
   upgrade; persist the fingerprint you activated with and reuse it.
2. **Use `detect()` for new activations only.**
3. **If you must migrate an installed base** (for example to close the cloning hole for machines
   already in the field), activate the new fingerprint first and delete the old machine after it
   succeeds, so the license never drops to zero seats. That briefly needs one free seat: raise the
   overage allowance or release a seat beforehand.
4. **The SDK never rewrites or silently upgrades a fingerprint, and `detect()` never reads a stored
   one.** The fingerprint is always your explicit input.

**Behaviour change in this release.** Activating with a plain string fingerprint (the existing
`CreateMachineOptions.of(String, String)` path) now also sends `metadata.fingerprint =
{"scheme": "custom"}`, so the server can tell a vendor-chosen fingerprint from a detected one, and
it refuses, with an `IllegalArgumentException` before any request, metadata of yours that already
has a top-level `fingerprint` key. The string itself is never put in the metadata. Rename that key
if you use it.

**Hardware or custom.** Use detection for a desktop or a server that is a machine. Use `Fingerprint`
with a value you control for anything detection cannot see through: containers, Kubernetes pods
(use a deployment id), auto-scaled or ephemeral nodes, CI runners, and per-user rather than
per-machine licensing. `NoUsableSourceException` lists every source tried and why, so a container
fails loudly instead of quietly taking the host's identity. On a platform with nothing to try (an
unsupported one, Android without the opt-in, or Windows or macOS without JNA) the list is empty and
`reason()` is `not-on-this-platform`; without JNA, `hint()` names the Maven coordinates to add.

**One source per fingerprint, never a hash of several.** A harmless hardware change then costs a
seat only if it touches that one source. The result carries `source()` and `strength()`.

| Source (`label()`) | Strength | Where | Readable without root or administrator? |
|---|---|---|---|
| `smbios-system-uuid` | hardware | Windows (default), Linux (pinned only) | Windows: yes. Linux: **no**, root only |
| `smbios-serial` | hardware | Windows (system serial, then baseboard serial), macOS (`IOPlatformSerialNumber`), Linux (pinned only) | Windows: yes. macOS: yes. Linux: no |
| `platform-uuid` | hardware | macOS | yes |
| `boot-disk-serial` | hardware | Linux, Windows | yes, if the disk has a serial. Some virtual disks have none |
| `permanent-mac` | hardware-weak | Linux, Windows | yes. On Windows, virtual Ethernet adapters (Hyper-V, VMware, TAP) report the same adapter type as a physical NIC and **may be selected** |
| `os-machine-id` | os-install | Linux `/etc/machine-id`, Windows `MachineGuid` | yes. **Refused unless you opt in** |

*Where this comes from.* The Linux column was measured as an unprivileged user on a VMware virtual
machine for the plan's research (a virtual disk there can have no serial at all, and a container has
no udev). The Windows and macOS columns are the plan's research (no administrator or root needed).
This SDK's own CI added one data point each, read as an ordinary user on GitHub-hosted virtual
machines, from the smoke test's log of CI run 46946782674 (commit `b42cd75`): on `windows-latest`
`smbios-system-uuid`, `smbios-serial`, `boot-disk-serial`, `permanent-mac` and `os-machine-id` each
returned a value, and on `macos-latest` `platform-uuid` and `smbios-serial` each returned a value.
Hosted Windows images vary (some disks expose a descriptor with no serial, which is `missing`), and
nothing was measured on bare metal, so a physical machine can differ.

Default order, first usable wins: Windows `smbios-system-uuid`, `smbios-serial`, `boot-disk-serial`,
`permanent-mac`; macOS `platform-uuid`, `smbios-serial`; Linux `boot-disk-serial`, `permanent-mac`.
Nothing here starts a process or makes a network call, and detection never depends on whether the
process runs as root, so a root run and a user run of the same machine agree.

**Root Linux services pin `smbios-system-uuid`.** It is the strongest source on Linux but only root
can read it, so the default order never uses it. A service that runs as root calls
`.sources(Source.SMBIOS_SYSTEM_UUID)`, as in the example above. A container running as root reads
its *host's* UUID, so every container on one host would share a fingerprint: containers use
`Fingerprint` with a deployment id.

**Pin the source after the first activation.** Store `fingerprint.source().label()` in your
application's config on first activation and detect with `.sources(Source.fromLabel(saved))` from
then on. That stops a later switch of source — a disk that gains a serial, say — and does not weaken
clone resistance, because the value is always re-read from the hardware.

**Why OS-install ids are refused by default.** `/etc/machine-id` and `MachineGuid` are copied by a
plain disk image, so a cloned machine would have the same fingerprint and share one seat. If your
product accepts that, call `.allowOsInstallIds(true)`; the result then says `os-install`. Pinning
`os-machine-id` also needs that opt-in, and a pin that is empty or repeats a source is refused with
`IllegalArgumentException`.

**Offline caveat.** A cached `.machine` file lets a clone run offline until its `exp`, and the server
never learns of it. Check machine files out with a bounded `ttl` — for example 7 to 30 days.

**Blocking call.** `detect()` takes a few milliseconds and does local reads. Do not call it on a UI
thread, an event loop, or a reactive scheduler's non-blocking pool; run it once at startup, or on a
worker thread.

**Privacy.** Only a namespaced SHA-256 leaves the machine. The raw serial, UUID or MAC is read inside
the detecting call, never logged, never put in an exception or `toString()`, and never written to
disk. The namespace is your account's UUID, so one machine has the same fingerprint across all of
your products and a different one for every other vendor. A slug is refused as a namespace
(`InvalidNamespaceException`); pass the UUID.

**Windows and macOS need JNA, as an optional dependency.** Linux needs nothing. On Windows and macOS
add the two artifacts below; without them `detect()` throws `NoUsableSourceException` with an empty
attempts list, `reason()` `not-on-this-platform` and `hint()` naming the coordinates. A source you
pin explicitly is still tried, because a pin means "only these": that gives one
`not-on-this-platform` failure per pinned source, each carrying the hint, and nothing fails to load.
If JNA is present but cannot start its native support (a read-only temporary directory, say), each
source reports `io-error` with a hint instead of the error escaping. The two artifacts are
optional in the published POM, so a consumer that never calls detection does not inherit them.

```kotlin
dependencies {
    runtimeOnly("net.java.dev.jna:jna:5.19.1")
    runtimeOnly("net.java.dev.jna:jna-platform:5.19.1")
}
```

**Android** has no hardware serial a normal app can read, so the default result is
`NoUsableSourceException`. `os-machine-id` there is `Settings.Secure.ANDROID_ID`, which is per
app-signing key rather than per device: opt in with `.allowOsInstallIds(true)` and pass your
application context with `.androidContext(context)`, or use `Fingerprint` with an id of your own.

**What this protects.** Casual imaging and cloning, and honest integration mistakes. It does not stop
a patched client from sending any string: the `source` and `strength` it reports are advisory, and
the server's own rating (below) comes from the source label alone, which it cannot verify either.

To see what a machine reports, run the conformance program, which prints only
`<fingerprint hex> <source label>`:

```sh
./gradlew -q fingerprintExample --args="<your-account-uuid>"
```

### Reading how the server rated a fingerprint

The server records the descriptor above on the machine and rates it **itself**, from the source
label alone, so a patched client cannot talk its way up. Read the rating back:

```java
import java.util.Arrays;
import java.util.List;
import sh.tamga.sdk.TamgaClient;
import sh.tamga.sdk.model.FingerprintStrength;
import sh.tamga.sdk.model.Machine;
import sh.tamga.sdk.model.MachineListOptions;
import sh.tamga.sdk.model.Policy;

/** The README's fingerprint-rating example, kept compiling. */
public final class FingerprintRatingExample {

  private FingerprintRatingExample() {
  }

  /** Reads back how the server rated one machine; warn-only, so the machine still validates. */
  static String describe(TamgaClient client, String machineId) {
    Machine machine = client.getMachine(machineId);
    String rating = machine.fingerprintStrength().wireValue();
    if (machine.fingerprintBelowMinimum()) {
      // The policy asked for a stronger fingerprint than this machine has.
      rating += " (below the policy minimum)";
    }
    // fingerprintScheme() and fingerprintSource() are null when nothing was reported.
    return machine.fingerprintScheme() + " " + machine.fingerprintSource() + " " + rating;
  }

  /** The weakest fingerprint a policy accepts, or null when it sets no minimum. */
  static FingerprintStrength minimum(TamgaClient client, String licenseId) {
    Policy policy = client.getLicensePolicy(licenseId);
    return policy.fingerprintMinStrength();
  }

  /** The weak machines of one license, whatever their policy says. */
  static List<Machine> weakMachines(TamgaClient client, String licenseId) {
    return client.listMachines(MachineListOptions.defaults()
        .licenseId(licenseId)
        .fingerprintStrengths(Arrays.asList(
            FingerprintStrength.HARDWARE_WEAK,
            FingerprintStrength.OS_INSTALL,
            FingerprintStrength.CUSTOM,
            FingerprintStrength.UNREPORTED)))
        .items();
  }
}
```

`FingerprintStrength` has the constants `HARDWARE`, `HARDWARE_WEAK`, `OS_INSTALL`, `INSTALLATION`
([installation identity](#licensing-in-containers)), `CUSTOM` and `UNREPORTED`, and keeps the string of any other level a newer server adds
(`isKnown()` is `false`, `wireValue()` is the original text), so such a level never makes a machine
or policy undecodable. There is no ordering: `Machine.fingerprintBelowMinimum()` is the server's
verdict against the policy's *current* minimum (`Policy.fingerprintMinStrength()`, `null` = no
minimum), and it only flags; an activation is never refused over it. Machines created before the
server tracked this, and every response from an older server, read as `UNREPORTED` with a `null`
scheme and source. A signed `.machine` file carries the same four attributes when the server that
issued it knew them. This is the server's `FingerprintStrength`, not the lower-case
`sh.tamga.sdk.fingerprint.Strength` this SDK claims in `metadata.fingerprint`.

## Environments (EE)

```java
TamgaClient client = TamgaClient.builder(accountId)
    .auth(AuthTransport.licenseKey(licenseKey))
    .environment("staging") // id or code
    .build();
```

`environment(...)` sends `Tamga-Environment` on every API request (not on artifact downloads from
object storage). Environments are an Enterprise feature: a Community server answers
`402 EE_REQUIRED` to a request that names one. Unset, no header is sent.

## Licensing in containers

A container, a CI runner or a cloned VM template has no stable hardware identifier. Use an
installation identity instead: a random id kept with the application's data.

```java
import java.nio.file.Paths;
import sh.tamga.sdk.model.CreateMachineOptions;
import sh.tamga.sdk.offline.FileStateBackend;

InstallationIdentity identity = InstallationIdentity.loadOrCreate(
    FileStateBackend.forInstallationIdentity(Paths.get("/var/lib/myapp"))); // a persistent volume

ActivationResult activation = client.activateMachine(
    CreateMachineOptions.ofInstallation(identity, licenseId), null);

HeartbeatScheduler heartbeat = HeartbeatScheduler.builder(client, activation.machine().id())
    .sequence(identity.heartbeatSequence())
    .onSequenceNotOk((machine, status) -> log.warn("heartbeat sequence: {}", status))
    .build();
heartbeat.start();
```

- **Keep the record on storage that lasts as long as the installation.** Without a volume every
  restart is a new machine. `FileStateBackend.forInstallationIdentity` uses its own file, so it can
  share a directory with the offline activator; with your own `StateBackend`, give the identity a
  store of its own. A damaged record is never silently replaced.
- **The heartbeat sequence.** The server hands out an opaque value on every ping and the SDK stores
  it before the call returns. `ENROLLED` is the normal first answer, and `DUPLICATE` is normal after
  a lost response or a failed save. If the identity cannot be read or locked, a scheduler with an
  `onTick` callback reports the error to it and then pings without a sequence, so the machine stays
  alive. Without `.sequence(...)`, heartbeats are unchanged.
- **Clone detection.** A restart alone is not a clone signal. What the server counts is a
  *conflict*: a `DUPLICATE` or `REGRESSED` value presented by a process other than the one that
  advanced it, which is what a second copy of the record does. The first conflict marks the machine
  `SUSPECTED`, sustained conflicts make it `CONFIRMED`; `SUSPECTED` clears by itself after the
  policy's grace period. A validation reports `CLONE_DETECTED` only when it is scoped to the
  machine's fingerprint and the policy's `clone_response` is `RESTRICT`. With a license key,
  deleting a `CONFIRMED` machine is refused (`409 CLONE_STATUS_LOCKED`).
- **Sharing one identity.** Create one `InstallationIdentity` per process. Several processes may
  share an identity **only through shared storage whose lock works across them**: each ping holds
  `StateBackend.exclusive` while it reads the value, pings and stores the new one.
  `FileStateBackend` locks across processes on a local file system; a network file system with
  unreliable locks does not qualify, and neither does a custom backend that keeps the default,
  unlocked `exclusive`. Copies of the record (a cloned volume, an image with a stored identity baked
  in, a restored snapshot) are what gets detected.
- **Replicas** that should each take a seat need an identity each.
- **Stateless workloads** that need no per-machine seat can skip activation and validate the license
  key at start and periodically. Where a seat per running replica is wanted, activate a lease on
  start, heartbeat it, and let a policy with `require_heartbeat` cull the dead ones; deactivate on a
  clean shutdown. With a license-key credential, deleting a machine that has been used counts
  against the policy's `max_transfers_per_year`.

## Offline verification

### License files (`.lic`)

`LicenseFile.parse` splits the PEM envelope and decodes the inner `{enc, sig, alg}` certificate
without trusting anything in it. Verification is a separate, explicit step.

```java
import sh.tamga.sdk.checkout.LicenseFile;
import sh.tamga.sdk.model.License;

LicenseFile file = LicenseFile.parse(pem);

// Signature only: returns false instead of throwing, for callers that want a plain boolean.
boolean authentic = file.verify(publicKey);

// Signature + decrypt + expiry, all fail-closed.
License license = file.verifyAndDecrypt(publicKey, licenseKey);
```

`licenseKey` derives the decryption key for an encrypted file (`alg` =
`aes-256-gcm+ml-dsa-87`). For a plain file (`alg` = `base64+ml-dsa-87`) it is compared, in
constant time, with the `key` the
file carries, and a different one is `LicenseKeyMismatchException` (`LICENSE_KEY_MISMATCH`): a
plain file is readable by anyone holding it, so the signature alone says nothing about whose it
is. **Prefer encrypted files** — set `requireEncrypted(true)` — and note a plain file carries the
license key in the clear.

The overloads taking a single `publicKey` and the ones taking a `SigningKeySet` both accept a
`LicenseVerifyOptions`; the older overloads behave as the defaults. Besides the signature, every
verification now checks the file's signed `iat` (a file issued in the future of the trusted clock is
`FileNotYetValidException`, the sign of a wound-back clock), and — unless
`enforceLicenseState(false)` — the license's own state: a suspended license is
`LicenseSuspendedException` and an expiry more than 60 seconds past is `LicenseExpiredException`.
Both carry the verified `License` and claims, as does `LicenseFileExpiredException`, so an
application with a grace period can catch them and keep reading the signed limits. Every verified
file also carries `raw()`, a copy of the whole signed payload, so a field this SDK does not model
yet is still reachable.

To read the signed claims, or to check expiry against a timestamp you trust more than the local
clock, use `verifyWithClaims`. Passing a server-supplied Unix timestamp is the recommended defence
against a user winding their system clock back to revive an expired file.

```java
import sh.tamga.sdk.checkout.LicenseFile;
import sh.tamga.sdk.model.License;
import sh.tamga.sdk.model.LicenseFileClaims;

License.LicenseWithClaims result =
    LicenseFile.parse(pem).verifyWithClaims(publicKey, licenseKey, serverUnixSeconds);

License license = result.license();
LicenseFileClaims claims = result.claims();

claims.issuedAt();   // iat
claims.expiresAt();  // exp, null when the file never expires
claims.id();         // jti, unique per checkout — usable for replay detection
claims.keyId();      // kid, so a file survives a signing-key rotation
```

### Machine files (`.machine`)

Machine files are verified with ML-DSA-87 under the context `tamga/machine-file/v1`, whatever the
file's self-declared `alg` says. Decryption needs both the license key and the target machine's
fingerprint.

```java
import sh.tamga.sdk.checkout.MachineFile;
import sh.tamga.sdk.model.LicenseScheme;
import sh.tamga.sdk.model.Machine;

MachineFile file = MachineFile.parse(pem);

Machine machine = file.verifyAndDecrypt(
    LicenseScheme.ML_DSA_87_SIGN, publicKey, licenseKey, fingerprint);

machine.fingerprint();
machine.heartbeatStatus();
```

**A machine file must carry its `license_id` and `policy_id`.** Every verify entry point rejects a
file whose signed payload lacks either, with an `OfflineFileFormatException`, rather than passing
it. The server has signed both since 2026-09-06, so a machine file issued before that date — one
an application cached long ago — is rejected and must be checked out again.

**Always compare the file with the machine.** A plain machine file's signature is as good on every
machine it is copied to; the fingerprint inside it is the only thing that binds it to one. The
verifiers therefore compare the fingerprint you pass with the signed one and throw
`FingerprintMismatchException` (`FINGERPRINT_MISMATCH`) when they differ. To verify a license file
and its machine file together — the recommended entry point — use
`OfflineCheckout.verifyLicenseAndMachine`; `MachineVerifyOptions` (`requireEncrypted`,
`requireExpiry`, `expectedLicenseId`, `expectedPolicyIds`) covers a machine file on its own.

Like `.lic` files, machine files are matched on `alg` exactly: `base64+ml-dsa-87` or
`aes-256-gcm+ml-dsa-87`. Any other value — an earlier algorithm, a `+v2` suffix, a case variant —
is an `UnsupportedAlgorithmException` with no fallback. `alg` is not covered by the signature, so
it is only ever compared, never used to choose how to verify.

The signed payload carries `meta` claims (`iat`/`exp`/`jti`/`kid`), and `exp` is enforced with a
60-second clock-skew tolerance — the same tolerance and the same
`TamgaCheckoutException.LicenseFileExpiredException` the `.lic` path uses. A checkout made without
a `ttl` produces a file with no `exp`, which genuinely never expires. Use `verifyWithClaims` to
read the claims and to supply a trusted timestamp instead of the local clock, which the user
controls:

```java
Machine.MachineWithClaims result = file.verifyWithClaims(
    LicenseScheme.ML_DSA_87_SIGN, publicKey, licenseKey, fingerprint, serverUnixSeconds);

result.claims().expiresAt();  // null when the checkout had no ttl
result.machine().fingerprint();
```

The one supported scheme is `ML_DSA_87_SIGN`; a `null` scheme means the same (it is what the
server stores for the default). Any other value — `LicenseScheme.UNKNOWN`, which is what an
unrecognised or removed scheme string reads as — throws
`TamgaCheckoutException.SchemeNotSupportedException`. The `SigningKeySet` overloads need no scheme.

The public key is the 2614-byte `SubjectPublicKeyInfo` DER of the account's ML-DSA-87 key
(standard base64 on the wire): the fixed 22-byte `id-ml-dsa-87` prefix followed by the 2592-byte
raw key. A key of another length or with another prefix — a bare raw key, a key of another algorithm —
is refused.

`MachineFile.validateTtl(int)` mirrors the server's `ttl` bounds (`> 0` and `<= 31536000`, i.e. 365
days) so a checkout request can fail fast client-side.

### Surviving a signing-key rotation

When an account rotates its ML-DSA-87 signing key, a file signed **before** the rotation is still
authentic — but against the current key alone it fails. Verifying against a *key set* that keeps
the retired key verifies both.

```java
import sh.tamga.sdk.checkout.LicenseFile;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.checkout.VerifiedLicenseFile;
import sh.tamga.sdk.error.TamgaCheckoutException;

// Public keys compiled into the build — no network, and the only path an installed application
// should use. Never merge keys fetched at runtime into this set.
SigningKeySet keys = SigningKeySet.ofPublicKeys(currentKeyBase64, previousKeyBase64);

try {
  VerifiedLicenseFile verified =
      LicenseFile.parse(pem).verifyWithClaims(keys, licenseKey, serverUnixSeconds);

  verified.license();
  verified.claims();
  verified.key().isRetired();  // authentic, but issued before the last rotation
} catch (TamgaCheckoutException.SignatureVerificationException e) {
  // No key in the set verifies the file: refuse it. It is forged or corrupted, or signed by a key
  // this build does not carry -- the remedy for that is a release with the new public key.
  e.trustedKeyIds();  // this set's own ids; nothing is read from the unverified file
}
```

`MachineFile` has the same pair of entry points, minus the scheme argument —
`verifyAndDecrypt(keys, licenseKey, fingerprint)` and
`verifyWithClaims(keys, licenseKey, fingerprint, nowUnixSeconds)`.

Two conditions come from the key set, both subclasses of `TamgaCheckoutException`:

| Condition | Meaning | What to do |
|---|---|---|
| `SignatureVerificationException` | No key in the set verifies the file. Its message and `trustedKeyIds()` list the set's own key ids. | Refuse the file. If it may be genuine and newer than your build, ship a release that compiles the new public key in; a vendor-controlled backend may refetch its set, an installed application must not. |
| `NoUsableSigningKeyException` | The set holds no usable ML-DSA-87 key at all. | Check what was compiled in. |

Three things are worth knowing before building on this:

- **The keys must not come over the wire.** A key set fetched at runtime is only trustworthy in a
  backend the vendor controls; an application installed on a customer's machine or site verifies
  only against keys compiled into its build and never merges fetched keys into that set, because a
  rogue host, a TLS-intercepting proxy or an edited config could then inject an attacker's own key
  and sign any license. `TamgaClient.listSigningKeys()` / `signingKeySet()` read
  `GET /v1/accounts/{accountId}/signing-keys` for vendor tooling; the route requires the
  `account.read` permission, which a license-key credential does not hold (`403`). Rotation is
  handled by shipping the new public key in a release *before* rotating, and keeping retired keys
  in the set.
- **Key sets are ML-DSA-87-only.** Only ML-DSA-87 keys are published or rotated; a key of any
  other algorithm in a fetched set is skipped (see `skippedKeyIds()`), and a pinned key that is not
  an ML-DSA-87 SPKI fails `SigningKeySet.ofPublicKeys` at startup.
- **The file's `kid` claim is never read to choose a key or an error.** Every key in the set is
  tried against the signature; the claim lives inside the signed payload, so nothing reads it
  until a key has verified. Each key's id is computed from its own public key, and a fetched
  entry whose served `id` disagrees is skipped. (A signed validation response is different: its
  `keyid` sits outside the signed body, so only the key it names is tried, and only a live key --
  status exactly `"active"`, no `retired` time -- is accepted, because a response is signed live
  by the active key.)

### Offline proofs

A "this machine is still valid" check for air-gapped environments. `generateOfflineProof` returns
`OfflineProofResult.proof()`: `v3.<payload>.<signature>`, signed with ML-DSA-87 under the context
`tamga/offline-proof/v3` (`null` if the server sent none; a `v1x0.` or `v2.` proof from an older
server is not accepted).

```java
import java.time.Duration;
import java.util.Collections;
import sh.tamga.sdk.proof.OfflineProofV3;

OfflineProofV3.Verified verified = OfflineProofV3.verify(
    proof, keys,
    OfflineProofV3.Expected.builder(accountId, machineId, fingerprint)
        .licenseId(licenseId)
        .productId(PRODUCT_ID)
        .dataset(Collections.<String, Object>singletonMap("nonce", myNonce))
        .build(),
    Duration.ofHours(24),
    trustedUnixSeconds);
```

The signature (4627 bytes, base64url without padding) covers the middle segment's ASCII bytes and is
checked before it is decoded. A v3 proof is refused
for a suspended license, for being issued in the future (`PROOF_NOT_YET_VALID`), for being older
than `maxAge` (`PROOF_TOO_OLD`), for another product, license, machine or fingerprint, and for a
`dataset` other than the one you require. `maxAge` is required: `OfflineProofV3.UNLIMITED` is an
explicit choice.

The dataset you require is compared with the one the signed payload carries; a proof is verified
over its own bytes, never over a re-serialised payload.

## Offline activation (air-gapped devices)

A device with no network at all can still be activated: it builds a request, a person carries it
(as a file, a QR code or a link) to the Tamga activation page on any connected device, and carries
the `.tamga` bundle the page returns back. The same exchange renews an expiring bundle and hands
the seat back (offline deactivation). `sh.tamga.sdk.offline` does no networking and no UI.

```java
OfflineActivator activator = new OfflineActivator(OfflineConfig.builder()
    .accountId(ACCOUNT_ID).productId(PRODUCT_ID)
    .licenseKey(licenseKey)
    .fingerprint(HardwareFingerprints.detector(ACCOUNT_ID).detect())
    // The account's ML-DSA-87 public keys, compiled into the build. Pin the keys you rotated out
    // as the second argument: they verify what is already installed but sign nothing new.
    .trustedKeys(SigningKeySet.ofPublicKeys(
        Arrays.asList(ACTIVE_KEY), Arrays.asList(ROTATED_OUT_KEY)))
    .pageBaseUrl("https://console.example.com")
    .build());
```

Call this at every start. It never mints a new request while one is waiting, so the request the
customer is carrying stays valid:

```java
static String startUp(OfflineActivator activator, MachineInfo machine) {
  OfflineStatus status;
  try {
    status = activator.status();
    if (status.state() == OfflineStatus.State.INSTALLED) {
      VerifiedOffline verified = activator.verifyInstalled();
      return "licensed until " + verified.bundle().expiresAt();
    }
  } catch (TamgaCheckoutException.LicenseFileExpiredException e) {
    // The files ran out: ask for a renewal (a pending one is carried again, never replaced).
    OfflineRequest renewal = activator.pendingRequest().isPresent()
        ? activator.pendingRequest().get()
        : activator.createRequest(RequestKind.RENEW);
    return "expired, carry " + renewal.fileName();
  } catch (OfflineException e) {
    if (e.code() != OfflineException.Code.STATE_TAMPERED) {
      throw e;  // STATE_BACKEND is transient (a lock wait, a busy disk): call again
    }
    // Damaged, foreign or tampered state, or a mis-set licence key: all look the same. An
    // activation request starts again from an empty record.
    status = OfflineStatus.none();
  }
  OfflineRequest request = status.state() == OfflineStatus.State.PENDING
      ? activator.pendingRequest().get()
      : activator.createRequest(RequestKind.ACTIVATE, machine);
  return "carry " + request.fileName();  // or show request.url() as a link or QR code
}
```

`request.fileBytes()` is the `.req` file; `request.url()` is the activation-page link (set when
`pageBaseUrl` is). When the `.tamga` file comes back, read it as UTF-8 text:

```java
VerifiedOffline verified = activator.importBundle(
    new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
```

Renew with `activator.createRequest(RequestKind.RENEW)` and import the answer the same way. To hand
the seat back:

```java
DeactivationReceipt receipt = activator.createDeactivationReceipt();  // the licence stops locally
// carry receipt.request() to the page; once the page accepted it:
activator.clearDeactivationReceipt(receipt.jti());
```

`pendingReceipts()` shows the receipts again after a restart (a receipt older than 7 days is
re-made, because the server refuses requests over 30 days old), and
`activator.receiptOutstanding()` tells an interface to keep nagging. Importing an activation or
renewal bundle for a machine drops that machine's outstanding receipts in the same write: once the
device is licensed again, "this device disabled itself" is no longer true, so the receipt must not
reach the page. Receipts for other machines stay.

**Errors and recovery.** `OfflineException.code()` is the stable thing to match on; the wire names
below are what the activation page or the server answers with.

| Where it shows | Name | What to do |
|---|---|---|
| The page or server | `OFFLINE_REQUEST_EXPIRED` | The request is older than 30 days. Call `createRequest` again: a pending request that old is forgotten, so this makes a new one. |
| The page or server, or `importBundle` throwing `LicenseFileExpiredException` for a bundle that has already expired | `OFFLINE_REPLAY_EXPIRED` | The bundle the page would replay has expired. Call `discardPending()`, then `createRequest` for a new request: without the discard the same pending request comes back and is answered the same way. |
| `importBundle` throws `FILE_NOT_YET_VALID` (`TamgaCheckoutException.FileNotYetValidException`) | `FILE_NOT_YET_VALID` | The device clock is more than 60 seconds behind real time, so a freshly issued bundle looks like it comes from the future. Correct the clock and import the same bundle again; a replay returns the same bundle. |
| A deactivation receipt the page answered with `404` (the seat is already gone) or another non-retryable `4xx` | none | It can never succeed. Clear it with `clearDeactivationReceipt(jti)`. Receipts that stay uncleared count toward the 16-receipt cap, and the 17th `createDeactivationReceipt` fails with `OFFLINE_RECEIPT_LIMIT`. |
| `createRequest` throws `OFFLINE_REQUEST_TOO_LARGE` | `OFFLINE_REQUEST_TOO_LARGE` | The built request is longer than 1536 bytes. SDK-only: it is never sent. Shorten the machine description. |
| `createRequest` throws `OFFLINE_CONFIG_INVALID` | `OFFLINE_CONFIG_INVALID` | A member of the request (a fingerprint, a machine field, the kind) is one the server would refuse. SDK-only: the server's own `OFFLINE_REQUEST_INVALID` is never reported for a local failure. |
| `importBundle` throws `FINGERPRINT_MISMATCH`; the page answers `422 FINGERPRINT_MISMATCH` to a deactivation | `FINGERPRINT_MISMATCH` | The same meaning on both sides: the fingerprint is not the one the machine was activated with. |

**What it protects and what it does not.** The state (the pending request, the installed bundle,
a high-water mark of the highest trusted time seen, the last 16 handed-back bundle ids) is sealed
with AES-256-GCM under a key derived from the licence key, account, product and fingerprint, kept
by default in one owner-only file, `offline-state-java-v1.bin`, in
`<data>/tamga/<account>/<product>/` under the platform's per-user data directory (every SDK has its
own file name, so two SDKs on one host never read each other's state; a path or backend you pass
yourself is used as given). A clock set back by
more than `rollbackToleranceSeconds` (default 300) raises `CLOCK_ROLLBACK`; importing a fresh
bundle is the way out. The seal stops third parties and casual edits, **not the licence holder**:
they hold the licence key and the fingerprint, so they can derive the key and forge the record
(replay an old bundle, undo a local deactivation, lower the high-water mark) until the bundle's
expiry. The real bounds are the server-side `offline_ttl` and the transfer limit: set an
`offline_ttl` if you need a hard bound, and implement `StateBackend` over an OS keychain or secure
element to raise the bar.

- **`STATE_TAMPERED`** covers every authentication failure of the sealed state, so a mis-set
  licence key or another device's fingerprint is indistinguishable from damage. The recovery is
  `createRequest(RequestKind.ACTIVATE)`, which starts from an empty record (and forgets handed-back
  bundle ids and outstanding receipts); nothing else resets anything.
- **Every refusal of a bad bundle is one opaque `OFFLINE_BUNDLE_INVALID`** (up to and including the
  signature check), so a forgery learns nothing about which check failed.
- **`verifyInstalled()` caches nothing**: it opens the state and checks three ML-DSA-87
  signatures, a few milliseconds on current hardware. Call it at start-up and keep the result.
- **Android and iOS-like sandboxes have no default directory:** pass a `FileStateBackend` over
  `Context.getNoBackupFilesDir()` (so the record is not backed up and restored on another device).
  The file backend locks a sibling file around every read-modify-write; it needs a local file
  system with working locks. Waiting for that lock is bounded (10 seconds), after which the call
  fails with `STATE_BACKEND` instead of running unlocked; a file system that cannot lock fails the
  same way at once. Reads, refusals and no-ops never take the lock or create the directory, and
  `pendingReceipts()` still shows (re-made, unsaved) receipts when the lock cannot be taken.
  `FileStateBackend.defaultDirectory` takes only lower-case UUID ids, because they become path
  segments. Keep the directory private to the application's user: the files are created
  owner-only on POSIX and inherit the directory's ACL on Windows, and an existing file's owner or
  mode is not checked.
- **Tests:** `TestBundles` (in `sh.tamga.sdk.testing`) builds a bundle that answers a request an
  activator created, signed by a `TestSigningKey` you trust in the test.

## Testing your integration

Every Tamga signature is made under a FIPS 204 context string, so a throwaway key and a generic
signing tool can no longer produce a file the SDK accepts. The package `sh.tamga.sdk.testing`
(same artifact, no extra dependency) generates a throwaway ML-DSA-87 key and builds the signed
artefacts in the server's exact format, so your own tests can drive the SDK's public verifiers
without a server:

| You want | Use |
|---|---|
| A key (random, or from a 32-byte seed for fixtures) | `TestSigningKey.generate()` / `fromSeed(seed)`; `publicKeyBase64()`, `keyId()` |
| A `.lic` file, plain or encrypted | `TestFiles.plainLicenseFile(...)` / `encryptedLicenseFile(...)` |
| A `.machine` file, plain or encrypted | `TestFiles.plainMachineFile(...)` / `encryptedMachineFile(...)` |
| The payload inside, every field overridable | `TestPayloads.license()` / `TestPayloads.machine()`, or your own JSON bytes |
| A `v3.` offline proof | `TestProofs.proofV3(key, new TestProofs.Claims()...)` |
| A signed validation response | `TestResponses.signedEnvelope(...)`, `TestResponses.validBody(...)` |
| A key set, with a retired key | `TestKeySets.active(...)` / `TestKeySets.withRetired(current, retired...)` |

```java
import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.Collections;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.LicenseFile;
import sh.tamga.sdk.checkout.LicenseVerifyOptions;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.checkout.VerifiedLicenseFile;
import sh.tamga.sdk.testing.TestFiles;
import sh.tamga.sdk.testing.TestPayloads;
import sh.tamga.sdk.testing.TestSigningKey;

class LicenseGateTest {

  @Test
  void acceptsAnEncryptedLicenseWithTheRightEntitlement() {
    TestSigningKey key = TestSigningKey.generate();
    String pem = TestFiles.encryptedLicenseFile(key, TestPayloads.license()
        .key("MY-TEST-KEY")
        .entitlements("PRO")
        .expiry(Instant.parse("2099-01-01T00:00:00Z")));

    // The application under test is configured with the *test* public key:
    SigningKeySet trusted = SigningKeySet.ofPublicKeys(key.publicKeyBase64());
    // (or TestKeySets.withRetired(current, previous) to test a rotation)

    VerifiedLicenseFile verified = LicenseFile.parse(pem).verifyWithClaims(
        trusted, "MY-TEST-KEY",
        LicenseVerifyOptions.builder()
            .requiredEntitlements(Collections.singletonList("PRO")).build());

    assertThat(verified.license().entitlements()).contains("PRO");
  }
}
```

The builders sign what you tell them to and nothing else is checked: a payload that is expired,
suspended or for another product is built as asked and left for the verifier to refuse, which is
what makes them useful for negative tests. The raw-JSON overloads sign bytes without reading
them, for a file that must be malformed on purpose, and `signWithRawContext` signs under an
arbitrary context to prove that a signature made for another format is refused.

> **Test-only.** Never call `sh.tamga.sdk.testing` from a shipped build, never embed a test public
> key in an application you ship (whoever holds a test key's seed can mint licences that your
> build would accept), and never sign real data with a test key. The verification path of the SDK
> does not depend on this package. A fixed seed committed to a repository makes that key public,
> which is fine for a test and is why a test key must never guard anything real.

### Live server tests

`LiveServerTest` runs against a real server and only when `TAMGA_TEST_URL`, `TAMGA_TEST_ACCOUNT`
and `TAMGA_TEST_LICENSE_KEY` are all set; otherwise JUnit reports it as disabled. The license needs
room for one more machine, which the test removes afterwards.

```sh
TAMGA_TEST_URL=https://... TAMGA_TEST_ACCOUNT=... TAMGA_TEST_LICENSE_KEY=... \
  ./gradlew test --tests sh.tamga.sdk.LiveServerTest
```

## Security notes

Every claim below points at the code that implements it.

**Key derivation is HKDF-SHA256 for both file formats**
(`src/main/java/sh/tamga/sdk/crypto/Hkdf.java`). License files use salt
`tamga:license-file-key-v1` with `info` `license-file`
(`Hkdf.java::deriveLicenseFileKey`); machine files use salt `tamga:machine-file-key-v1` with
`info` = the machine fingerprint (`Hkdf.java::deriveMachineFileKey`). The two derivations never
collide. The pre-v2 license-file transform — raw license-key bytes zero-padded or truncated to 32 —
is **removed, not deprecated**; the class that implemented it no longer exists.

**Offline license files must be format v2, and v1 files are rejected outright with no fallback.**
This is a real behavioral break: a `.lic` file issued before v2 must be re-issued. `alg` is pinned
to exactly `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87`
(`OfflineFileAlg.java`, called from `LicenseFile.java::verify`); the signed
payload must carry `meta` claims `iat`/`exp`/`jti`/`kid`
(`License.java::parseResourcePayloadWithClaims`, `LicenseFileClaims.java`); and `exp` is enforced
with a 60-second clock-skew tolerance, not merely reported
(`LicenseFile.java::verifyWithClaims`). v1 put the requested expiry only in the envelope around the
certificate, never inside the signed bytes, which made every trial file permanent for anyone who
kept the raw certificate string.

**The license-file signature covers the base64 string of `enc`, not its decoded bytes**
(`LicenseFile.java::verify`). This is the single most common implementation bug in a Tamga client;
`LicenseFileTest` has a dedicated regression that signs the decoded bytes and asserts the file is
rejected.

**The ML-DSA-87 verifier takes the context from the API, never from the input**
(`MlDsa87.java::verify`). Callers pass an `MlDsa87.Context` enum constant — the format they set out
to verify — and BouncyCastle encodes it as FIPS 204 prescribes (`0x00 ‖ len(ctx) ‖ ctx ‖ M`); the
SDK never prepends the string itself, and there is no way to ask for the empty context. The key
must be exactly 2614 bytes beginning with the `id-ml-dsa-87` SPKI prefix and the signature exactly
4627 bytes; anything else is `false` before any verification math. A file's `BEGIN` label and its
`alg` are outside the signed bytes, so neither selects a context: `PemEnvelope.strip` requires the
reader's own label, and a relabelled file fails the signature.

**Canonical JSON sorts keys by UTF-8 bytes, never by `String.compareTo()`**
(`CanonicalJson.java`, a public utility the SDK itself no longer needs for verification). Java's
natural string ordering is UTF-16 code-unit ordering, which diverges from UTF-8 byte ordering for
astral-plane characters.

**AES-GCM decryption fails closed** (`AesGcm.java::open`): a tag mismatch throws rather than
returning unauthenticated plaintext, and is surfaced as a distinct
`TamgaCheckoutException.DecryptionException` so callers can tell "wrong license key" from "possibly
forged file" (`EncryptedPayloadDecryptor.java::decrypt`).

Reporting a vulnerability: see [SECURITY.md](SECURITY.md). Do not open a public issue.

## Known gaps

This SDK is a protocol client, not a licensing-enforcement framework. These are deliberate
boundaries, not oversights.

**Left to your application**

- **Choosing what a machine fingerprint is made of, when detection does not fit.** `Fingerprint`
  reads no hardware identifiers, and [hardware detection](#hardware-fingerprints) is opt-in: a
  cloned VM template shares its identifiers, a container has none, a replaced motherboard changes
  them, and no default is right for both a desktop app and a Kubernetes sidecar. For containers,
  pods and auto-scaled nodes use an [installation identity](#licensing-in-containers) or produce a
  stable set of components yourself (per-user licensing is yours too);
  `Fingerprint` combines them into one string identically across all eight SDKs; see
  [Machine fingerprints](#machine-fingerprints).
- **Embedding the account public key**, plus its rotation and key-id handling. Offline verification
  takes the key as a parameter; getting it into the binary is out of scope.
- **Persistence.** The SDK writes only what you ask it to (offline activation state, the
  installation identity, downloaded artifacts). Storing `.lic`/`.machine` files, deciding when to
  refresh them, and securing the license key (keychain, DPAPI, file permissions) are yours. The
  only cache is the 60-second in-memory entitlement cache, which does not survive a restart.
- **Grace periods and offline policy.** How many days to run without a network, and how many
  validation failures to tolerate, are product decisions the SDK does not make.
- **Deciding what to do with a machine whose activation could not be validated.** If
  `activateMachine` creates the machine and the validation call then fails, the machine is handed
  back on `TamgaActivationValidationException` rather than deleted — a network blip is not a verdict
  about the license. Retry the validation, or delete it.
- **Clock trust.** A user who moves the clock backwards can revive an expired file. Offline
  verification accepts an explicit `now`, so you can pass a server-supplied timestamp — but
  choosing to do so is up to you.
- **Enforcement.** A `ValidationCode` says what happened, not what your application should do
  about it.

**Server-side preconditions**

- **License-key authentication is off unless the policy enables it.** `AuthTransport.licenseKey`
  requires the license's policy to set `authentication_strategy` to `LICENSE` or `MIXED`. It
  defaults to `TOKEN`, and `NONE` is refused the same way, so a correct key answers
  `401 LICENSE_NOT_ALLOWED` (`TamgaApiException.LicenseNotAllowedException`) on every call until
  an operator changes the policy. It is a configuration precondition — not a retryable failure,
  and not a reason to re-prompt for the key. A suspended license is refused with
  `401 LICENSE_SUSPENDED`, and an expired one whose policy uses `REVOKE_ACCESS` with
  `401 LICENSE_EXPIRED`; under the other three expiration strategies an expired license still
  authenticates and validation reports `EXPIRED`.

**Server-side limitations this SDK inherits**

- **`.machine` file expiry is enforced entirely client-side.** The file does carry a signed `exp`
  (this SDK used to state it did not, and never read it — a machine file consequently verified
  forever), but the server never re-checks an already-issued offline file, so the `ttl` you
  requested at checkout is only as binding as the client that reads it.
- **5 of the 24 `ValidationCode` values are unreachable.** All 24 are modelled for
  forward-compatibility, and `ValidationCode.reachable()` reports which. Do not build behaviour on
  an unreachable one. `ENTITLEMENTS_MISSING` and `FINGERPRINT_SCOPE_MISMATCH` moved into the
  reachable set once the server started enforcing those two scope fields, and
  `HEARTBEAT_NOT_STARTED`, `HEARTBEAT_DEAD` (fingerprint scope under `require_heartbeat`) and
  `TOO_MANY_USERS` are reachable since the API patch. The retired global counter's own verdict,
  `TOO_MANY_USES`, is gone from this vocabulary entirely — its replacement, per-entitlement meters,
  is enforced by `incrementEntitlementUsage` directly (`422 METER_LIMIT_EXCEEDED`), never by
  `validate`. See [Entitlements and meters](#entitlements-and-meters).
- **Six `Scope` fields are enforced** — product, policy, user, environment, and now also
  `fingerprint` and `entitlements`, which used to be parsed and ignored. `entitlements` takes
  entitlement *codes*, compared case-insensitively, and is satisfied by policy-inherited
  entitlements too.
- **`Scope.withVersion` / `withChecksum` are deprecated and no longer sent.** The server rejects
  the entire validate call with `422 SCOPE_NOT_SUPPORTED` when either field is present, so a
  caller who sets one would get no verdict at all. Dropping them degrades that to a validate which
  simply does not apply the constraint.
- **The heartbeat window is policy-driven; 600s is only the fallback.** The server's effective
  window is `policy.heartbeat_duration` when the policy sets it, and 600s only when it is null.
  **`HeartbeatScheduler`'s default interval is still computed against the 600s fallback**, so on a
  policy with a shorter window the default ping rate is too slow and machines will read `DEAD`
  between pings. Read the policy and size the interval from it —
  `.policy(client.getLicensePolicy(licenseId))` on the builder does both. Use `getLicensePolicy`,
  not `getPolicy`: the standalone policy route needs a permission a license key does not hold and
  answers `403`, while the nested one is authorised as a license read.
  `Machine.nextHeartbeatAt()` is not a substitute — it reveals the true window only on
  `GET /machines/{id}`, the machine list, `check-out` and `generate-offline-proof`, while
  `create`/activate, `ping-heartbeat`, `reset-heartbeat` and `PATCH /machines/{id}` report the
  600s fallback, and nothing on the wire says which kind you are holding.

  **The ping interval is floored at one second** — `HeartbeatScheduler.MINIMUM_INTERVAL`, applied
  by `Builder.interval(...)`, `intervalForWindow(...)` and the process scheduler alike. A `500ms`
  `Duration` becomes `1s`; `45s` is untouched. The parameter is a `Duration` while the policy
  field is `heartbeat_duration` in **seconds**, so a hand-rolled unit conversion lands in the
  clamped range by ordinary mistake. It is a floor rather than a check on what
  `ScheduledExecutorService.scheduleAtFixedRate` refuses, because that method rejects a period of
  `0` and honours a period of `1` *exactly*, at ~1000 pings a second — a rule guarding only what
  the runtime refuses would clamp `0` and wave `1` through, which describes where a number came
  from rather than what it does. Null, zero and negative still mean "unspecified" and keep the
  `DEFAULT_INTERVAL` fallback.

  ⚠️ **The server judges liveness on truncated whole seconds**, which is easy to restate
  pessimistically. `heartbeat_status_within` compares
  `(now - last_heartbeat_at).num_seconds() <= window_secs`, and chrono's `num_seconds()`
  truncates, so a machine reads `DEAD` only once its age reaches `window_secs + 1` seconds — every
  window carries one free second. A 1s window is therefore served comfortably by a 1s ping (2s of
  slack, not zero), which is what makes a flat floor safe on short windows. What the floor *does*
  cost is the `/3` divisor's promise of two tolerable consecutive losses: `heartbeat_duration` 3
  is the first window where floor and divisor agree, 2 keeps one spare ping, 1 keeps none, and
  steady state holds all three. The only window it cannot hold is `0`, whose entire grace *is*
  that free second; chasing it would need a ~333ms ping, tying this SDK's request rate to a
  truncation artifact rather than a protocol guarantee, so it deliberately does not. A negative
  window is unserveable at any rate. The whole interaction is pinned window by window in
  `SchedulerWindowTest`.
- **A heartbeat scheduler must never stop on a status — any status.** The only terminal signal
  from a ping is a **404** (`TamgaApiException.NotFoundException`), which means the row is gone;
  hang re-activation off that. A stale machine is always one successful ping away from `ALIVE`,
  because the ping write is a bare `SET last_heartbeat_at = NOW()` with no resurrection check, so
  stopping is what would actually lose it.
- **A ping response can never report `DEAD`.** `ping-heartbeat` writes `last_heartbeat_at = NOW()`
  and then derives `heartbeat_status` from that same timestamp, so it always answers `ALIVE` or
  `RESURRECTED`. An earlier version of the bullet above framed the keep-pinging rule around "a
  `DEAD` reading from a ping" — the rule is right, but that observation cannot happen on that
  route. `reset-heartbeat` and `create` likewise only ever yield `NOT_STARTED`. `validate` is the
  exception: since the API patch it can genuinely answer `HEARTBEAT_DEAD` (and
  `HEARTBEAT_NOT_STARTED`) once `scope.fingerprint` is set under `policy.require_heartbeat`, so a
  `case DEAD` branch belongs on a validate response, never on a ping tick callback.
- **`DEAD` is still a real server state**, just not one a ping shows, and it does not mean the
  machine was culled. It means only that the last ping is older than the window: the server
  computes it from `last_heartbeat_at` alone and never consults `policy.require_heartbeat`, which
  defaults to `false` and is exactly what the cull job requires before it removes anything — so on
  a default policy nothing is ever culled and a machine sits in `DEAD` indefinitely with its row
  and its seat still in place. In this SDK it surfaces only through the checkout-family reads,
  which resolve the machine through a policy-joined query: `MachineFile.verifyAndDecrypt` (from
  `checkOutMachine`) and `generateOfflineProof`. `getMachine` and `listMachines` now show it
  directly, as does `updateMachine` — a write, but one that resets no heartbeat column — so a
  `case DEAD` branch against those is reachable rather than dead code.
- **The entitlements listing does not paginate at all.** It is a union of directly attached and
  policy-inherited rows, which one keyset cursor cannot describe, so the server accepts
  `page[after]` and never reads it. `listEntitlements` does not send it and always reports a null
  next cursor; `limit` still works, capped at 100. A license with more than 100 effective
  entitlements cannot be enumerated completely, which also bounds `hasEntitlement`: a `true` is
  always authoritative, a `false` only below that ceiling. Keyset paging *does* work on
  `listComponents`.
- **An inherited entitlement is not fetchable by id.** `Entitlement.inherited()` flags the ones a
  license holds through its policy; `getEntitlement` resolves direct attachments only and answers
  404 for the rest, so list-then-get-each is not a valid pattern here.
- **`resetHeartbeat` and `generateOfflineProof` always fail for a license key.** Both are gated on
  role rather than permission and need an admin, developer, product or environment token. Since
  `resetHeartbeat` is the only server-side way to unstick a wedged heartbeat job, that recovery
  belongs to an operator, not to the embedded client.
- **Process rows are never reaped, so delete them yourself.** The server's reaper for expired
  process registrations is not wired up: a row created by `createProcess` outlives the process it
  describes and keeps counting against the license's process limit until something deletes it. Use
  `deleteProcess`, or `ProcessHeartbeatScheduler.dispose()`, which stops pinging and deletes in one
  call. `close()` deliberately only stops the timer, so a try-with-resources block never destroys
  server state on its own.
- **`listMachines` pages by offset; every other listing here does not.** It takes a page number and
  size and returns `OffsetPage`, whose `hasNextPage()` is the server's own answer. `listComponents`
  and `listMachineProcesses` are keyset and return `Page`, where the cursor is synthesized from a
  full page. They are not interchangeable.
- **There is no filter on the fingerprint itself on the machine collection.** The only fingerprint
  filter selects by the server's rating (`MachineListOptions.fingerprintStrengths`). The free-text
  filter is a substring match across name, hostname *and* fingerprint, so it narrows but never
  identifies.
  `findMachineByFingerprint` sends it and then compares the fingerprint exactly on the rows that
  come back; a machine merely containing the fingerprint in its hostname is not a match.
- **Re-activation is opt-in, and scoped to the license.** A stable fingerprint means an application
  that activates on every launch gets `409 FINGERPRINT_TAKEN` on every launch after the first.
  `activateMachine(options, scope, ActivationOptions.defaults().reuseTakenFingerprint(true))`
  resolves that to the existing machine instead. A fingerprint held under a *different* license —
  which the wider uniqueness strategies permit — still raises the conflict: that case is precisely
  the seat-sharing the server refuses, and a machine resource carries no license id, so returning
  one would leave you pinging a machine your license does not own. A reused machine is never rolled
  back on an over-limit verdict, because its seat predates the call.
- **`getLicense`, `getMachine` and `updateMachine` are not scoped to your own license.** The server
  authorises them on a permission alone and applies no license-scope check, so a credential that
  can call them reaches every license and machine in the account — and `getLicense` returns each
  license's `key` in plain text. That is a server-side gap reported upstream; no client can close
  it. Do not build a "read your own license" feature on it and describe it as isolated.
- **`getPolicy` always fails for a license key.** It needs the `policy.read` permission, which a
  license token does not carry, so it answers `403`. `getLicensePolicy(licenseId)` reaches the same
  resource through a route authorised as a license read and works.
- **`updateMachine` cannot clear a field.** The server merges with `COALESCE`, so an omitted field
  and an explicit null both mean "leave unchanged". It is also the one write whose response can
  still report `DEAD`, and whose `nextHeartbeatAt()` is the 600s fallback rather than the policy
  window.
- **`quickValidate` writes `last_validated_at`** — unless the request carries an `Origin` header,
  in which case the server skips the write and returns a byte-identical response, so the caller
  cannot tell. This SDK never sets `Origin`, but a proxy that adds one silently disables the
  write. `validateById` with `withSkipTouch(true)` is the only reliably side-effect-free check.
- **Machine `memory` and `disk` are megabytes, not bytes.** Reporting bytes inflates the license's
  running total by a factor of about a million and makes the next activation on that license fail
  with `MEMORY_LIMIT_EXCEEDED`.
- **The upgrade check cannot tell you that you are up to date.** `checkForUpgrade` wraps
  `GET /releases/actions/upgrade`, which answers `204` **both** when no newer release exists and
  when one exists that this license is not entitled to — deliberately, so a refusal cannot leak
  the existence of a build the caller may not have. `UpgradeCheckResult.updateOffered() == false`
  therefore means *no update is available to you*, never *you are on the latest version*, and
  there is no client-side way to separate them. A suspended license is the exception: it comes
  back as `403` rather than being folded into the `204`. No download URL is returned by the check
  itself — the bytes hang off the release's artifacts, which `listArtifacts` and
  `requestArtifactDownload` now reach (reading artifact metadata was always permitted to a licence
  key; fetching the bytes was not, until `Role::LicenseToken` gained `artifact.download`. Creating,
  updating, deleting and uploading artifacts remain out of reach and are not modelled). RFC 9421 response-signature verification is still not implemented.

**Transport hardening**

- **Redirects are not followed** by the client this SDK builds for you. The API never
  legitimately redirects, and following one is unsafe: OkHttp strips the `Authorization` header on
  a cross-origin redirect but does *not* strip a `Cookie` header, which is how
  `AuthTransport.sessionCookie` sends its credential. Supplying your own `OkHttpClient` opts out
  of this, and then the redirect policy is yours.
- **Response bodies are capped at 32 MiB.** A timeout bounds how long a response may take, not how
  large it may be.
- **The `x-ratelimit-*` headers are surfaced, but only on the error path.** The server's rate-limit
  middleware writes all four -- `limit`, `remaining`, `reset` and `window` -- onto every response it
  handles, and they arrive as `ResponseMetadata.rateLimit()`, a `RateLimitInfo`. Like the rest of
  that bag they reach you through `TamgaApiException.responseMetadata()`, so a successful call
  discards them: the useful reading is the 429 that survives the retry budget. Absence is normal
  and is `RateLimitInfo.ABSENT` (`-1`), never `0` -- rate limiting is disabled outright when the
  server cannot build its Redis pool, and then no header is written at all. `reset` is an absolute
  Unix timestamp, not a delay.
- **Exception messages embed server-supplied text.** `TamgaApiException.getMessage()` includes the
  server's `detail`. Treat it as untrusted when logging.

**Packaging**

- **No Android artifact.** The SDK is plain Java with no native code, and OkHttp is used precisely
  so it runs on Android — but no AAR is published and Android is not part of the CI matrix.
- **No asynchronous API.** Every endpoint method blocks. Wrap calls in your own executor if you
  need them off the calling thread.

## Documentation

- [tamga.sh](https://tamga.sh) — product documentation and account setup.
- [Javadoc](https://javadoc.io/doc/sh.tamga/tamga-sdk) — published API reference for each release.
- [`SECURITY.md`](SECURITY.md) — offline-format security contract and vulnerability reporting.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — build, test and release workflow.
- [`CLAUDE.md`](CLAUDE.md) — architecture notes and the gotchas worth reading before changing
  anything under `crypto/`, `checkout/` or `proof/`.

## License

MIT — see [LICENSE](LICENSE).
