package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.crypto.Hkdf;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.License;
import sh.tamga.sdk.support.CheckoutFixture;
import sh.tamga.sdk.support.MlDsaKey;

class LicenseFileTest {

  private static MlDsaKey generateKey() {
    return MlDsaKey.generate();
  }

  @Test
  void parseAndVerifySucceedsForValidPlainFile() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson("TEST-LICENSE-KEY");
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signLicense(enc, key);
    String pem = CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(false));

    LicenseFile file = LicenseFile.parse(pem);

    assertThat(file.verify(key.publicKey())).isTrue();
  }

  @Test
  void verifyAndDecryptDecodesEveryLicenseField() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.fullLicensePayloadJson("TAMGA-FULL-FIELDS");
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signLicense(enc, key);
    String pem = CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(false));

    LicenseFile file = LicenseFile.parse(pem);
    byte[] publicKey = key.publicKey();
    License license = file.verifyAndDecrypt(publicKey, "TAMGA-FULL-FIELDS");

    assertThat(license.expiry()).isNotNull();
    assertThat(license.lastValidatedAt()).isNotNull();
    assertThat(license.lastCheckInAt()).isNotNull();
    assertThat(license.metadata()).containsEntry("seats", 5);
    assertThat(license.metadata()).containsEntry("tier", "pro");
    assertThat(license.metadata()).containsEntry("trial", false);
    assertThat(license.metadata()).containsKey("note");
  }

  @Test
  void verifyAndDecryptReturnsLicenseForValidPlainFile() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson("TAMGA-ABC-123");
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signLicense(enc, key);
    String pem = CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(false));

    LicenseFile file = LicenseFile.parse(pem);
    byte[] publicKey = key.publicKey();
    License license = file.verifyAndDecrypt(publicKey, "TAMGA-ABC-123");

    assertThat(license.id()).isEqualTo("lic_123");
    assertThat(license.key()).isEqualTo("TAMGA-ABC-123");
    assertThat(license.suspended()).isFalse();
  }

  @Test
  void verifyAndDecryptReturnsLicenseForValidEncryptedFile() {
    MlDsaKey signingKey = generateKey();
    String licenseKey = "TAMGA-ENCRYPTED-KEY";
    byte[] aesKey = Hkdf.deriveLicenseFileKey(licenseKey);
    byte[] json = CheckoutFixture.licensePayloadJson(licenseKey);
    String enc = CheckoutFixture.encryptedEnc(json, aesKey);
    String sig = CheckoutFixture.signLicense(enc, signingKey);
    String pem = CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(true));

    LicenseFile file = LicenseFile.parse(pem);
    byte[] publicKey = signingKey.publicKey();
    License license = file.verifyAndDecrypt(publicKey, licenseKey);

    assertThat(license.key()).isEqualTo(licenseKey);
  }

  @Test
  void verifyAndDecryptThrowsSignatureVerificationExceptionForWrongPublicKey() {
    MlDsaKey signingKey = generateKey();
    MlDsaKey otherKey = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson("TEST-LICENSE-KEY");
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signLicense(enc, signingKey);
    String pem = CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(false));

    LicenseFile file = LicenseFile.parse(pem);
    byte[] wrongPublicKey = otherKey.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(wrongPublicKey, "unused-for-plain"))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void verifyAndDecryptThrowsDecryptionExceptionForWrongLicenseKeyOnEncryptedFile() {
    MlDsaKey signingKey = generateKey();
    byte[] aesKey = Hkdf.deriveLicenseFileKey("REAL-KEY");
    byte[] json = CheckoutFixture.licensePayloadJson("REAL-KEY");
    String enc = CheckoutFixture.encryptedEnc(json, aesKey);
    String sig = CheckoutFixture.signLicense(enc, signingKey);
    String pem = CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(true));

    LicenseFile file = LicenseFile.parse(pem);
    byte[] publicKey = signingKey.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(publicKey, "WRONG-KEY"))
        .isInstanceOf(TamgaCheckoutException.DecryptionException.class);
  }

  /**
   * CRITICAL regression: the ML-DSA-87 signature must cover {@code enc}'s base64 STRING bytes, not
   * the decoded payload bytes. Confirm a signature computed over the DECODED bytes (the common
   * implementation mistake) does NOT verify against this SDK's {@link LicenseFile#verify}, which
   * signs/verifies over the string form.
   */
  @Test
  void verifyFailsWhenSignatureWasComputedOverDecodedBytesNotEncsBase64StringBytes() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson("TEST-LICENSE-KEY");
    String enc = CheckoutFixture.plainEnc(json);

    // Deliberately sign the DECODED bytes (json) instead of enc's string bytes.
    String sig = Base64.getEncoder().encodeToString(key.sign(json, MlDsa87.Context.LICENSE_FILE));
    String pem = CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(false));

    LicenseFile file = LicenseFile.parse(pem);

    assertThat(file.verify(key.publicKey())).isFalse();
  }

  @Test
  void verifyReturnsFalseForTamperedEncPayload() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson("TEST-LICENSE-KEY");
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signLicense(enc, key);
    String pem = CheckoutFixture.wrapLicensePem(enc + "tampered", sig, CheckoutFixture.alg(false));

    LicenseFile file = LicenseFile.parse(pem);

    assertThat(file.verify(key.publicKey())).isFalse();
  }

  @Test
  void verifyReturnsFalseForWrongPublicKey() {
    MlDsaKey signingKey = generateKey();
    MlDsaKey otherKey = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson("TEST-LICENSE-KEY");
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signLicense(enc, signingKey);
    String pem = CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(false));

    LicenseFile file = LicenseFile.parse(pem);

    assertThat(file.verify(otherKey.publicKey())).isFalse();
  }

  @Test
  void verifyReturnsFalseForMalformedBase64Signature() {
    MlDsaKey key = generateKey();
    String pem = CheckoutFixture.wrapLicensePem("AA==", "not valid base64!!!",
        CheckoutFixture.alg(false));

    LicenseFile file = LicenseFile.parse(pem);

    assertThat(file.verify(key.publicKey())).isFalse();
  }

  /**
   * The alg is matched exactly. Every earlier algorithm, a suffixed or case variant and another
   * ML-DSA parameter set are refused with an error -- never read as ML-DSA-87 and never skipped.
   */
  @Test
  void verifyThrowsForAnyAlgOtherThanTheTwoMlDsaForms() {
    MlDsaKey key = generateKey();
    byte[] publicKey = key.publicKey();

    for (String alg : new String[] {"base64+rsa", "base64+ed25519+v2", "base64+ed25519",
        "aes-256-gcm+ed25519+v2", "base64+ecdsa-p256+v2", "base64+rsa-pss+v2",
        "base64+ecdsa-p384-sha384+v2", "BASE64+ECDSA-P384-SHA384", "base64+ecdsa-p384",
        "base64+ecdsa-p384-sha256", "aes-256-gcm+ecdsa-p384-sha384+v2", "base64+ecdsa-p384-sha384",
        "base64+ml-dsa-87+v2", "BASE64+ML-DSA-87", "base64+ml-dsa-65", "ml-dsa-87", "", " "}) {
      String pem = CheckoutFixture.wrapLicensePem("AA==", "AA==", alg);
      LicenseFile file = LicenseFile.parse(pem);

      assertThatThrownBy(() -> file.verify(publicKey)).as(alg)
          .isInstanceOf(TamgaCheckoutException.UnsupportedAlgorithmException.class);
    }
  }

  @Test
  void anEncryptedAlgOnPlainOnlyEntryPointIsStillExactlyMatched() {
    MlDsaKey key = generateKey();
    String enc = Base64.getEncoder().encodeToString(new byte[] {1, 2, 3});
    String pem = CheckoutFixture.wrapLicensePem(enc, CheckoutFixture.signLicense(enc, key),
        "aes-256-gcm+ecdsa-p256+v2");
    LicenseFile file = LicenseFile.parse(pem);
    byte[] publicKey = key.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(publicKey, "unused"))
        .isInstanceOf(TamgaCheckoutException.UnsupportedAlgorithmException.class);
  }

  @Test
  void signatureOfTheWrongLengthDoesNotVerify() {
    MlDsaKey key = generateKey();
    String enc = CheckoutFixture.plainEnc(CheckoutFixture.licensePayloadJson("K"));
    byte[] signature = key.sign(enc.getBytes(StandardCharsets.UTF_8),
        MlDsa87.Context.LICENSE_FILE);

    for (int length : new int[] {96, 4626, 4628}) {
      String sig = Base64.getEncoder().encodeToString(java.util.Arrays.copyOf(signature, length));
      LicenseFile file = LicenseFile.parse(
          CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(false)));

      assertThat(file.verify(key.publicKey())).as("length " + length).isFalse();
    }
  }

  @Test
  void verifyAndDecryptThrowsForMalformedEncBase64() {
    MlDsaKey key = generateKey();
    String enc = "not valid base64!!!";
    String sig = CheckoutFixture.signLicense(enc, key);
    String pem = CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(false));

    LicenseFile file = LicenseFile.parse(pem);
    byte[] publicKey = key.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(publicKey, "unused"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void verifyAndDecryptThrowsForMalformedPayloadJson() {
    MlDsaKey key = generateKey();
    byte[] notResourceJson = "not resource json".getBytes(StandardCharsets.UTF_8);
    String enc = Base64.getEncoder().encodeToString(notResourceJson);
    String sig = CheckoutFixture.signLicense(enc, key);
    String pem = CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(false));

    LicenseFile file = LicenseFile.parse(pem);
    byte[] publicKey = key.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(publicKey, "unused"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void verifyAndDecryptThrowsForShortEncryptedPayload() {
    MlDsaKey key = generateKey();
    String enc = Base64.getEncoder().encodeToString(new byte[] {1, 2, 3});
    String sig = CheckoutFixture.signLicense(enc, key);
    String pem = CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(true));

    LicenseFile file = LicenseFile.parse(pem);
    byte[] publicKey = key.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(publicKey, "unused"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void parseThrowsForMissingBeginMarker() {
    assertThatThrownBy(() -> LicenseFile.parse("not a pem file\n-----END LICENSE FILE-----"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void parseThrowsForMissingEndMarker() {
    assertThatThrownBy(() -> LicenseFile.parse("-----BEGIN LICENSE FILE-----\nnot a pem file"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  /**
   * SECURITY regression: a crafted string shorter than {@code beginMarker.length() +
   * endMarker.length()} that still independently satisfies startsWith/endsWith must not crash the
   * length computation -- see {@link PemEnvelope}'s guard.
   */
  @Test
  void parseThrowsForShortOverlappingMarkers() {
    String begin = "-----BEGIN LICENSE FILE-----";
    String end = "-----END LICENSE FILE-----";
    String overlapping = begin + end.substring(5);

    assertThatThrownBy(() -> LicenseFile.parse(overlapping))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void parseThrowsForMalformedBase64Body() {
    String pem = "-----BEGIN LICENSE FILE-----\nnot valid base64!!!\n-----END LICENSE FILE-----";

    assertThatThrownBy(() -> LicenseFile.parse(pem))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void parseThrowsForMalformedCertificateJson() {
    byte[] notCertificate = "not a certificate".getBytes(StandardCharsets.UTF_8);
    String body = Base64.getEncoder().encodeToString(notCertificate);
    String pem = "-----BEGIN LICENSE FILE-----\n" + body + "\n-----END LICENSE FILE-----";

    assertThatThrownBy(() -> LicenseFile.parse(pem))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  // ── Format v2: expiry inside the signature ─────────────────────────────────

  private static final long EXP = 1_767_229_200L;

  @Test
  void anExpiredFileIsRefusedEvenThoughItsSignatureIsValid() {
    // The whole point of v2. In v1 the requested TTL lived only in the JSON:API envelope around
    // the certificate, so a 24-hour trial file stayed cryptographically valid forever and the
    // client -- which is the attacker -- simply kept the PEM.
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson("K", EXP);
    String enc = CheckoutFixture.plainEnc(json);
    String pem = CheckoutFixture.wrapLicensePem(
        enc, CheckoutFixture.signLicense(enc, key), CheckoutFixture.alg(false));

    LicenseFile file = LicenseFile.parse(pem);
    byte[] publicKey = key.publicKey();

    assertThatThrownBy(() -> file.verifyWithClaims(publicKey, "K", EXP + 3600))
        .isInstanceOf(TamgaCheckoutException.LicenseFileExpiredException.class);
  }

  @Test
  void fileWithinTtlVerifiesAndExposesClaims() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson("K", EXP);
    String enc = CheckoutFixture.plainEnc(json);
    String pem = CheckoutFixture.wrapLicensePem(
        enc, CheckoutFixture.signLicense(enc, key), CheckoutFixture.alg(false));

    License.LicenseWithClaims result = LicenseFile.parse(pem)
        .verifyWithClaims(key.publicKey(), "K", EXP - 3600);

    assertThat(result.claims().expiresAt()).isEqualTo(EXP);
    assertThat(result.claims().id()).isEqualTo("test-jti");
    assertThat(result.claims().keyId()).isEqualTo("test-kid");
  }

  @Test
  void fileWithoutExpClaimNeverExpires() {
    // Checkout without a `ttl` produces no `exp`. That must read as perpetual, not as "expired at
    // the epoch".
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.licensePayloadJson("K");
    String enc = CheckoutFixture.plainEnc(json);
    String pem = CheckoutFixture.wrapLicensePem(
        enc, CheckoutFixture.signLicense(enc, key), CheckoutFixture.alg(false));

    License.LicenseWithClaims result = LicenseFile.parse(pem)
        .verifyWithClaims(key.publicKey(), "K", Long.MAX_VALUE / 2);

    assertThat(result.claims().expiresAt()).isNull();
  }

  @Test
  void v1PayloadWithoutMetaIsRefused() {
    // Second line behind the alg gate: a file must not reach the expiry check with nothing to
    // check.
    MlDsaKey key = generateKey();
    byte[] v1 = ("{\"data\":{\"id\":\"lic_123\",\"type\":\"licenses\","
        + "\"attributes\":{\"key\":\"K\",\"suspended\":false}}}")
        .getBytes(java.nio.charset.StandardCharsets.UTF_8);
    String enc = CheckoutFixture.plainEnc(v1);
    String pem = CheckoutFixture.wrapLicensePem(
        enc, CheckoutFixture.signLicense(enc, key), CheckoutFixture.alg(false));

    LicenseFile file = LicenseFile.parse(pem);
    byte[] publicKey = key.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(publicKey, "K"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessageContaining("pre-v2");
  }

  // ------------------------------------------- the caller's kind picks the context, not the file

  /**
   * A genuine machine file -- same key, valid signature -- handed to the licence-file reader. As it
   * is, its {@code BEGIN MACHINE FILE} label is refused; relabelled, the signature was made under
   * {@code tamga/machine-file/v1} and fails under {@code tamga/license-file/v1}.
   */
  @Test
  void genuineMachineFileIsRejectedByTheLicenceFileReader() {
    MlDsaKey key = generateKey();
    String enc = CheckoutFixture.plainEnc(
        CheckoutFixture.machinePayloadJson("fp-cross", null, key.keyId()));
    String sig = CheckoutFixture.signMachine(enc, key);

    assertThatThrownBy(() -> LicenseFile.parse(
        CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false))))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);

    LicenseFile relabelled =
        LicenseFile.parse(CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(false)));
    assertThat(relabelled.verify(key.publicKey())).isFalse();
    assertThatThrownBy(() -> relabelled.verifyAndDecrypt(
        SigningKeySet.ofPublicKeys(Base64.getEncoder().encodeToString(key.publicKey())), "K"))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  /** A licence file signed under the offline-proof or validation-response context fails too. */
  @Test
  void signatureUnderAnyOtherContextIsRejected() {
    MlDsaKey key = generateKey();
    String enc = CheckoutFixture.plainEnc(CheckoutFixture.licensePayloadJson("K"));

    for (MlDsa87.Context context : new MlDsa87.Context[] {MlDsa87.Context.MACHINE_FILE,
        MlDsa87.Context.OFFLINE_PROOF, MlDsa87.Context.VALIDATION_RESPONSE}) {
      String sig = key.signBase64(enc, context);
      LicenseFile file =
          LicenseFile.parse(CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(false)));

      assertThat(file.verify(key.publicKey())).as(context.value()).isFalse();
    }
  }
}
