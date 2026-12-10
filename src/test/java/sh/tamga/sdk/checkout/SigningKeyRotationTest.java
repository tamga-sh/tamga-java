package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.crypto.Hkdf;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.LicenseScheme;
import sh.tamga.sdk.model.SigningKey;
import sh.tamga.sdk.support.CheckoutFixture;
import sh.tamga.sdk.support.MlDsaKey;

/**
 * The defect this whole path exists to close: an offline file signed BEFORE the account rotated
 * its ML-DSA-87 signing key is authentic, and against a single embedded key it fails with exactly
 * the error a forgery produces -- so a paying customer holding a valid file is locked out and the
 * error sends support to the wrong place.
 */
class SigningKeyRotationTest {

  private static final String LICENSE_KEY = "TAMGA-ROTATION-TEST";
  private static final String FINGERPRINT = "fp-rotation";

  private static MlDsaKey generateKey() {
    return MlDsaKey.generate();
  }

  private static String publicKeyBase64(MlDsaKey key) {
    return Base64.getEncoder().encodeToString(key.publicKey());
  }

  private static SigningKey resource(String publicKey, String status) throws IOException {
    String keyId = MlDsa87.keyId(Base64.getDecoder().decode(publicKey));
    String json = "{\"type\":\"signing-keys\",\"id\":\"" + keyId
        + "\",\"attributes\":{\"algorithm\":\"ml_dsa_87\",\"publicKey\":\"" + publicKey
        + "\",\"status\":\"" + status + "\",\"created\":\"2026-01-01T00:00:00Z\"}}";
    return SigningKey.fromResourceNode(new ObjectMapper().readTree(json));
  }

  private static String licensePem(MlDsaKey signer, String keyId) {
    return licensePem(signer, keyId, null);
  }

  private static String licensePem(MlDsaKey signer, String keyId, Long exp) {
    byte[] json = CheckoutFixture.licensePayloadJson(LICENSE_KEY, exp, keyId);
    String enc = CheckoutFixture.plainEnc(json);
    return CheckoutFixture.wrapLicensePem(enc, CheckoutFixture.signLicense(enc, signer),
        CheckoutFixture.alg(false));
  }

  private static String machinePem(MlDsaKey signer, String keyId) {
    byte[] json = CheckoutFixture.machinePayloadJson(FINGERPRINT, null, keyId);
    String enc = CheckoutFixture.plainEnc(json);
    return CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, signer),
        CheckoutFixture.alg(false));
  }

  /**
   * Asserts the one outcome of a file no trusted key verifies: exactly a signature failure whose
   * trusted ids are the set's, and whose message never carries the {@code kid} the file claims.
   */
  private static void assertUntrustedSignature(ThrowingCallable call, String claimedKeyId,
      String... trustedKeyIds) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(TamgaCheckoutException.SignatureVerificationException.class)
        .hasMessageContaining("(key ids: " + String.join(", ", trustedKeyIds) + ")")
        .satisfies(e -> {
          assertThat(((TamgaCheckoutException.SignatureVerificationException) e).trustedKeyIds())
              .containsExactly(trustedKeyIds);
          if (claimedKeyId != null) {
            assertThat(e.getMessage()).doesNotContain(claimedKeyId);
          }
        });
  }

  // ------------------------------------------------------------- the defect

  @Test
  void fileSignedBeforeTheRotationStillVerifiesAgainstTheRetiredKey() throws IOException {
    // The whole point of the endpoint: retired keys are published so an old file keeps verifying.
    MlDsaKey retired = generateKey();
    MlDsaKey current = generateKey();
    SigningKeySet keys = SigningKeySet.of(Arrays.asList(
        resource(publicKeyBase64(current), "active"),
        resource(publicKeyBase64(retired), "retired")));
    String pem = licensePem(retired, retired.keyId());

    VerifiedLicenseFile verified =
        LicenseFile.parse(pem).verifyWithClaims(keys, LICENSE_KEY, 1_767_225_600L);

    assertThat(verified.license().id()).isEqualTo("lic_123");
    assertThat(verified.claims().keyId()).isEqualTo(retired.keyId());
    // The key that actually verified comes back, so a caller can see the file predates the
    // rotation and is due a fresh checkout even though nothing is wrong with it.
    assertThat(verified.key().isRetired()).isTrue();
    assertThat(verified.key().keyId()).isEqualTo(retired.keyId());
  }

  @Test
  void singleKeyPathStillReportsTheSameFileAsForged() {
    // The behaviour being fixed, pinned so the contrast is explicit rather than asserted in prose:
    // against the current key alone, an authentic pre-rotation file is indistinguishable from a
    // forgery.
    MlDsaKey retired = generateKey();
    MlDsaKey current = generateKey();
    String pem = licensePem(retired, retired.keyId());

    LicenseFile file = LicenseFile.parse(pem);

    assertThat(file.verify(current.publicKey())).isFalse();
    assertThatThrownBy(() -> file.verifyAndDecrypt(current.publicKey(),
        LICENSE_KEY))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  // ------------------------------------------- when no trusted key verifies

  @Test
  void fileSignedByKeyTheSetLacksIsSignatureFailureNamingOnlyTheSet() {
    // The file is genuine, just signed by a key this set does not hold. Its kid is never read to
    // say so: the only outcome is the signature failure, naming the set's own ids.
    MlDsaKey missing = generateKey();
    MlDsaKey held = generateKey();
    SigningKeySet keys = SigningKeySet.ofPublicKeys(publicKeyBase64(held));
    String claimed = missing.keyId();
    String pem = licensePem(missing, claimed);

    assertUntrustedSignature(
        () -> LicenseFile.parse(pem).verifyWithClaims(keys, LICENSE_KEY, 1_767_225_600L),
        claimed, held.keyId());
  }

  /**
   * A {@code kid} a forger controls: a CRLF that would split a log line or a header, a marker, and
   * enough padding to flood a message. Written as JSON escapes, so the parsed claim holds a real
   * CR and LF.
   */
  private static final String HOSTILE_KID_JSON =
      "evil\\r\\nInjected-Header: yes " + String.join("", Collections.nCopies(4096, "a"));

  @Test
  void hostileKidInFileSignedByAnUntrustedKeyNeverReachesTheError() {
    MlDsaKey untrusted = generateKey();
    MlDsaKey held = generateKey();
    SigningKeySet keys = SigningKeySet.ofPublicKeys(publicKeyBase64(held));
    String plain = licensePem(untrusted, HOSTILE_KID_JSON);
    byte[] json = CheckoutFixture.licensePayloadJson(LICENSE_KEY, null, HOSTILE_KID_JSON);
    String enc = CheckoutFixture.encryptedEnc(json, Hkdf.deriveLicenseFileKey(LICENSE_KEY));
    String encrypted = CheckoutFixture.wrapLicensePem(enc,
        CheckoutFixture.signLicense(enc, untrusted), CheckoutFixture.alg(true));
    String machine = machinePem(untrusted, HOSTILE_KID_JSON);

    for (ThrowingCallable call : new ThrowingCallable[] {
        () -> LicenseFile.parse(plain).verifyWithClaims(keys, LICENSE_KEY, 1_767_225_600L),
        () -> LicenseFile.parse(encrypted).verifyWithClaims(keys, LICENSE_KEY, 1_767_225_600L),
        () -> MachineFile.parse(machine).verifyWithClaims(keys, LICENSE_KEY, FINGERPRINT, 1L)}) {
      assertUntrustedSignature(call, "Injected-Header", held.keyId());
      assertThatThrownBy(call).satisfies(e -> assertThat(e.getMessage())
          .doesNotContain("\r").doesNotContain("\n").doesNotContain("evil")
          .doesNotContain("aaaaaaaa").hasSizeLessThan(600));
    }
  }

  @Test
  void tamperedFileNamingHeldKeyIsSignatureFailure() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson(LICENSE_KEY, null,
        key.keyId());
    String enc = CheckoutFixture.plainEnc(json);
    String forgedSignature = Base64.getEncoder().encodeToString(new byte[MlDsa87.SIGNATURE_LENGTH]);
    String pem = CheckoutFixture.wrapLicensePem(enc, forgedSignature, CheckoutFixture.alg(false));
    SigningKeySet keys = SigningKeySet.ofPublicKeys(publicKeyBase64(key));

    assertUntrustedSignature(
        () -> LicenseFile.parse(pem).verifyWithClaims(keys, LICENSE_KEY, 1_767_225_600L),
        null, key.keyId());
  }

  @Test
  void fileThatNamesNoKeyAtAllIsSignatureFailure() {
    MlDsaKey signer = generateKey();
    MlDsaKey held = generateKey();
    SigningKeySet keys = SigningKeySet.ofPublicKeys(publicKeyBase64(held));
    String pem = licensePem(signer, null);

    assertUntrustedSignature(
        () -> LicenseFile.parse(pem).verifyWithClaims(keys, LICENSE_KEY, 1_767_225_600L),
        null, held.keyId());
  }

  @Test
  void anEmptyKeySetReportsNoUsableKeyRatherThanAnUnknownOne() {
    MlDsaKey signer = generateKey();
    String pem = licensePem(signer, signer.keyId());

    assertThatThrownBy(() -> LicenseFile.parse(pem)
        .verifyWithClaims(SigningKeySet.empty(), LICENSE_KEY, 1_767_225_600L))
        .isInstanceOf(TamgaCheckoutException.NoUsableSigningKeyException.class);
    // The cast is needed because a bare null literal matches both the byte[] and the
    // SigningKeySet overload -- the one call shape the addition makes ambiguous, and only for a
    // call that was already meaningless.
    assertThatThrownBy(() -> LicenseFile.parse(pem)
        .verifyWithClaims((SigningKeySet) null, LICENSE_KEY, 1_767_225_600L))
        .isInstanceOf(TamgaCheckoutException.NoUsableSigningKeyException.class);
  }

  @Test
  void setWhoseOnlyKeysWereUnusableNamesThemInTheError() {
    // Distinct from an empty set only in the diagnostics: the caller fetched keys and every one of
    // them was dropped, which is worth saying out loud next to the failure.
    MlDsaKey signer = generateKey();
    String pem = licensePem(signer, signer.keyId());
    SigningKeySet keys = SigningKeySet.of(Collections.singletonList(
        SigningKey.mlDsa87("0000000000000000", "!!!not base64!!!")));

    assertThatThrownBy(() -> LicenseFile.parse(pem).verifyWithClaims(keys, LICENSE_KEY, 1L))
        .isInstanceOf(TamgaCheckoutException.NoUsableSigningKeyException.class)
        .satisfies(e -> assertThat(
            ((TamgaCheckoutException.NoUsableSigningKeyException) e).presentKeyIds())
            .containsExactly("0000000000000000"));
  }

  @Test
  void keyServedUnderAnIdThatIsNotItsOwnIsSkippedAndReported() {
    // The account's published row carries the wrong id -- a server-side fault a client cannot
    // fix, and no client can tell which of the two ids the account meant. The set computes ids
    // from the keys themselves, so the row is skipped and reported rather than trusted.
    MlDsaKey signer = generateKey();
    SigningKeySet keys = SigningKeySet.of(Collections.singletonList(
        SigningKey.mlDsa87("deadbeefdeadbeef", publicKeyBase64(signer))));
    String pem = licensePem(signer, signer.keyId());

    assertThat(keys.size()).isZero();
    assertThat(keys.skippedKeyIds()).containsExactly("deadbeefdeadbeef");
    assertThat(keys.mismatchedKeyIds()).containsExactly("deadbeefdeadbeef");
    assertThat(keys.contains("deadbeefdeadbeef")).isFalse();
    assertThat(keys.contains(signer.keyId())).isFalse();
    assertThatThrownBy(
        () -> LicenseFile.parse(pem).verifyWithClaims(keys, LICENSE_KEY, 1_767_225_600L))
        .isExactlyInstanceOf(TamgaCheckoutException.NoUsableSigningKeyException.class);
  }

  @Test
  void keyServedUnderItsOwnIdVerifiesAndIsReportedUnderThatId() {
    MlDsaKey signer = generateKey();
    SigningKeySet keys = SigningKeySet.of(Collections.singletonList(
        SigningKey.mlDsa87(signer.keyId(), publicKeyBase64(signer))));
    String pem = licensePem(signer, signer.keyId());

    VerifiedLicenseFile verified =
        LicenseFile.parse(pem).verifyWithClaims(keys, LICENSE_KEY, 1_767_225_600L);

    assertThat(verified.key().keyId()).isEqualTo(signer.keyId());
    assertThat(keys.keyIds()).containsExactly(signer.keyId());
    assertThat(keys.mismatchedKeyIds()).isEmpty();
    assertThat(keys.skippedKeyIds()).isEmpty();
  }

  // ------------------------------------------------------ encrypted files

  @Test
  void encryptedLicenseFileVerifiesAndDecryptsThroughKeySet() {
    MlDsaKey signer = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson(LICENSE_KEY, null,
        signer.keyId());
    String enc = CheckoutFixture.encryptedEnc(json, Hkdf.deriveLicenseFileKey(LICENSE_KEY));
    String pem = CheckoutFixture.wrapLicensePem(enc, CheckoutFixture.signLicense(enc, signer),
        CheckoutFixture.alg(true));
    SigningKeySet keys = SigningKeySet.ofPublicKeys(publicKeyBase64(signer));

    VerifiedLicenseFile verified =
        LicenseFile.parse(pem).verifyWithClaims(keys, LICENSE_KEY, 1_767_225_600L);

    assertThat(verified.license().key()).isEqualTo(LICENSE_KEY);
  }

  @Test
  void anEncryptedFileWithTheWrongLicenseKeyFailsAtDecryptionNotVerification() {
    // The signature covers enc's base64 string, so it verifies before the license key is used at
    // all. Keeping the two distinct is what lets a caller say "check your license key" instead of
    // "this file may be forged".
    MlDsaKey signer = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson(LICENSE_KEY, null,
        signer.keyId());
    String enc = CheckoutFixture.encryptedEnc(json, Hkdf.deriveLicenseFileKey(LICENSE_KEY));
    String pem = CheckoutFixture.wrapLicensePem(enc, CheckoutFixture.signLicense(enc, signer),
        CheckoutFixture.alg(true));
    SigningKeySet keys = SigningKeySet.ofPublicKeys(publicKeyBase64(signer));

    assertThatThrownBy(() -> LicenseFile.parse(pem).verifyWithClaims(keys, "WRONG-KEY", 1L))
        .isInstanceOf(TamgaCheckoutException.DecryptionException.class);
  }

  @Test
  void unverifiableFileWithTheWrongLicenseKeyIsSignatureFailureNotDecryptionOne() {
    // Signature first: with the wrong license key the payload could not be decrypted either, but
    // nothing tries -- the answer is the signature failure, never a hint about the payload.
    MlDsaKey signer = generateKey();
    MlDsaKey held = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson(LICENSE_KEY, null,
        signer.keyId());
    String enc = CheckoutFixture.encryptedEnc(json, Hkdf.deriveLicenseFileKey(LICENSE_KEY));
    String pem = CheckoutFixture.wrapLicensePem(enc, CheckoutFixture.signLicense(enc, signer),
        CheckoutFixture.alg(true));
    SigningKeySet keys = SigningKeySet.ofPublicKeys(publicKeyBase64(held));

    assertUntrustedSignature(() -> LicenseFile.parse(pem).verifyWithClaims(keys, "WRONG-KEY", 1L),
        signer.keyId(), held.keyId());
  }

  // -------------------------------------------------- claims still enforced

  @Test
  void theSignedExpiryIsEnforcedOnTheKeySetPathToo() {
    MlDsaKey signer = generateKey();
    SigningKeySet keys = SigningKeySet.ofPublicKeys(publicKeyBase64(signer));
    String pem = licensePem(signer, signer.keyId(), 1_767_225_600L);

    assertThatThrownBy(
        () -> LicenseFile.parse(pem).verifyWithClaims(keys, LICENSE_KEY, 1_767_225_700L))
        .isInstanceOf(TamgaCheckoutException.LicenseFileExpiredException.class);
  }

  @Test
  void ttlLessFileVerifiesThroughTheWallClockEntryPoint() {
    MlDsaKey signer = generateKey();
    SigningKeySet keys = SigningKeySet.ofPublicKeys(publicKeyBase64(signer));
    String pem = licensePem(signer, signer.keyId());

    VerifiedLicenseFile verified = LicenseFile.parse(pem).verifyAndDecrypt(keys, LICENSE_KEY);

    assertThat(verified.license().id()).isEqualTo("lic_123");
    assertThat(verified.claims().expiresAt()).isNull();
  }

  @Test
  void anUnsupportedAlgIsRejectedBeforeAnyKeyIsTried() {
    MlDsaKey signer = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson(LICENSE_KEY, null, "whatever");
    String enc = CheckoutFixture.plainEnc(json);
    String pem = CheckoutFixture.wrapLicensePem(enc, CheckoutFixture.signLicense(enc, signer),
        "base64+ed25519+v2");

    assertThatThrownBy(() -> LicenseFile.parse(pem)
        .verifyWithClaims(SigningKeySet.ofPublicKeys(publicKeyBase64(signer)), LICENSE_KEY, 1L))
        .isInstanceOf(TamgaCheckoutException.UnsupportedAlgorithmException.class);
  }

  // ------------------------------------------------------- machine files

  @Test
  void machineFileSignedBeforeRotationVerifiesAgainstTheRetiredKey() throws IOException {
    MlDsaKey retired = generateKey();
    MlDsaKey current = generateKey();
    SigningKeySet keys = SigningKeySet.of(Arrays.asList(
        resource(publicKeyBase64(current), "active"),
        resource(publicKeyBase64(retired), "retired")));
    String pem = machinePem(retired, retired.keyId());

    VerifiedMachineFile verified = MachineFile.parse(pem)
        .verifyWithClaims(keys, LICENSE_KEY, FINGERPRINT, 1_767_225_600L);

    assertThat(verified.machine().fingerprint()).isEqualTo(FINGERPRINT);
    assertThat(verified.key().isRetired()).isTrue();
  }

  @Test
  void encryptedMachineFileVerifiesAndDecryptsThroughKeySet() {
    MlDsaKey signer = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson(FINGERPRINT, null,
        signer.keyId());
    String enc = CheckoutFixture.machineEncryptedEnc(json,
        Hkdf.deriveMachineFileKey(LICENSE_KEY, FINGERPRINT));
    String pem = CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, signer),
        CheckoutFixture.alg(true));
    SigningKeySet keys = SigningKeySet.ofPublicKeys(publicKeyBase64(signer));

    VerifiedMachineFile verified = MachineFile.parse(pem)
        .verifyAndDecrypt(keys, LICENSE_KEY, FINGERPRINT);

    assertThat(verified.machine().fingerprint()).isEqualTo(FINGERPRINT);
    assertThat(verified.claims().keyId()).isEqualTo(signer.keyId());
  }

  @Test
  void machineFileSignedByKeyTheSetLacksIsSignatureFailureNamingOnlyTheSet() {
    MlDsaKey missing = generateKey();
    MlDsaKey held = generateKey();
    SigningKeySet keys = SigningKeySet.ofPublicKeys(publicKeyBase64(held));
    String pem = machinePem(missing, "0f0f0f0f0f0f0f0f");

    assertUntrustedSignature(() -> MachineFile.parse(pem)
        .verifyWithClaims(keys, LICENSE_KEY, FINGERPRINT, 1L), "0f0f0f0f0f0f0f0f", held.keyId());
  }

  @Test
  void machineFileWithAnEarlierAlgIsRefusedByTheKeySetPath() {
    // A key set holds ML-DSA-87 keys only. A file claiming an earlier algorithm is refused, never
    // tried against a key.
    MlDsaKey signer = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson(FINGERPRINT, null, "0f0f0f0f0f0f0f0f");
    String enc = CheckoutFixture.plainEnc(json);
    String pem = CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, signer),
        "base64+rsa-sha256+v2");

    assertThatThrownBy(() -> MachineFile.parse(pem)
        .verifyWithClaims(SigningKeySet.ofPublicKeys(publicKeyBase64(signer)), LICENSE_KEY,
            FINGERPRINT, 1L))
        .isInstanceOf(TamgaCheckoutException.UnsupportedAlgorithmException.class);
  }

  @Test
  void theSchemeAwareMachinePathIsUnchanged() {
    MlDsaKey signer = generateKey();
    String pem = machinePem(signer, signer.keyId());

    assertThat(MachineFile.parse(pem)
        .verify(LicenseScheme.ML_DSA_87_SIGN, signer.publicKey())).isTrue();
  }

  @Test
  void theSignedExpiryIsEnforcedOnTheMachineKeySetPathToo() {
    MlDsaKey signer = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson(FINGERPRINT, 1_767_225_600L,
        signer.keyId());
    String enc = CheckoutFixture.plainEnc(json);
    String pem = CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, signer),
        CheckoutFixture.alg(false));
    SigningKeySet keys = SigningKeySet.ofPublicKeys(publicKeyBase64(signer));

    assertThatThrownBy(() -> MachineFile.parse(pem)
        .verifyWithClaims(keys, LICENSE_KEY, FINGERPRINT, 1_767_225_700L))
        .isInstanceOf(TamgaCheckoutException.LicenseFileExpiredException.class);
  }

  @Test
  void licenseFileWhoseEncIsNotBase64IsSignatureFailure() {
    MlDsaKey held = generateKey();
    String pem = CheckoutFixture.wrapLicensePem("!!!not base64!!!",
        Base64.getEncoder().encodeToString(new byte[MlDsa87.SIGNATURE_LENGTH]),
        CheckoutFixture.alg(false));

    assertUntrustedSignature(() -> LicenseFile.parse(pem)
        .verifyWithClaims(SigningKeySet.ofPublicKeys(publicKeyBase64(held)), LICENSE_KEY, 1L),
        null, held.keyId());
  }

  @Test
  void encryptedLicenseFileSignedByAnAbsentKeyIsNeverDecryptedToLabelTheFailure() {
    // The license key is right, so the payload could be decrypted -- and is not: a file whose
    // signature fails is never decrypted or parsed, so its kid cannot reach the error.
    MlDsaKey missing = generateKey();
    MlDsaKey held = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson(LICENSE_KEY, null,
        missing.keyId());
    String enc = CheckoutFixture.encryptedEnc(json, Hkdf.deriveLicenseFileKey(LICENSE_KEY));
    String pem = CheckoutFixture.wrapLicensePem(enc, CheckoutFixture.signLicense(enc, missing),
        CheckoutFixture.alg(true));

    assertUntrustedSignature(() -> LicenseFile.parse(pem)
        .verifyWithClaims(SigningKeySet.ofPublicKeys(publicKeyBase64(held)), LICENSE_KEY, 1L),
        missing.keyId(), held.keyId());
  }

  @Test
  void machineFileWhoseEncIsNotBase64IsSignatureFailure() {
    MlDsaKey held = generateKey();
    String pem = CheckoutFixture.wrapMachinePem("!!!not base64!!!",
        Base64.getEncoder().encodeToString(new byte[MlDsa87.SIGNATURE_LENGTH]),
        CheckoutFixture.alg(false));

    assertUntrustedSignature(() -> MachineFile.parse(pem)
        .verifyWithClaims(SigningKeySet.ofPublicKeys(publicKeyBase64(held)), LICENSE_KEY,
            FINGERPRINT, 1L), null, held.keyId());
  }

  @Test
  void machineFileWithNoKeyIdClaimIsSignatureFailure() {
    MlDsaKey signer = generateKey();
    MlDsaKey held = generateKey();
    String pem = machinePem(signer, null);

    assertUntrustedSignature(() -> MachineFile.parse(pem)
        .verifyWithClaims(SigningKeySet.ofPublicKeys(publicKeyBase64(held)), LICENSE_KEY,
            FINGERPRINT, 1L), null, held.keyId());
  }

  @Test
  void machineFileWhosePayloadIsNotJsonIsSignatureFailure() {
    MlDsaKey signer = generateKey();
    MlDsaKey held = generateKey();
    String enc = CheckoutFixture.plainEnc("not json at all".getBytes(StandardCharsets.UTF_8));
    String pem = CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, signer),
        CheckoutFixture.alg(false));

    assertUntrustedSignature(() -> MachineFile.parse(pem)
        .verifyWithClaims(SigningKeySet.ofPublicKeys(publicKeyBase64(held)), LICENSE_KEY,
            FINGERPRINT, 1L), null, held.keyId());
  }

  @Test
  void encryptedMachineFileSignedByAnAbsentKeyIsNeverDecryptedToLabelTheFailure() {
    MlDsaKey missing = generateKey();
    MlDsaKey held = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson(FINGERPRINT, null, "0f0f0f0f0f0f0f0f");
    String enc = CheckoutFixture.machineEncryptedEnc(json,
        Hkdf.deriveMachineFileKey(LICENSE_KEY, FINGERPRINT));
    String pem = CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, missing),
        CheckoutFixture.alg(true));

    assertUntrustedSignature(() -> MachineFile.parse(pem)
        .verifyWithClaims(SigningKeySet.ofPublicKeys(publicKeyBase64(held)), LICENSE_KEY,
            FINGERPRINT, 1L), "0f0f0f0f0f0f0f0f", held.keyId());
  }

  @Test
  void encryptedMachineFileWithTheWrongFingerprintIsSignatureFailure() {
    MlDsaKey signer = generateKey();
    MlDsaKey held = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson(FINGERPRINT, null, "0f0f0f0f0f0f0f0f");
    String enc = CheckoutFixture.machineEncryptedEnc(json,
        Hkdf.deriveMachineFileKey(LICENSE_KEY, FINGERPRINT));
    String pem = CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, signer),
        CheckoutFixture.alg(true));

    assertUntrustedSignature(() -> MachineFile.parse(pem)
        .verifyWithClaims(SigningKeySet.ofPublicKeys(publicKeyBase64(held)), LICENSE_KEY,
            "wrong-fingerprint", 1L), null, held.keyId());
  }
}
