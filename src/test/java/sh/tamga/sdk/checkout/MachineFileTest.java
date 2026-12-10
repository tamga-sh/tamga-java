package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.crypto.Hkdf;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.HeartbeatStatus;
import sh.tamga.sdk.model.LicenseScheme;
import sh.tamga.sdk.model.Machine;
import sh.tamga.sdk.support.CheckoutFixture;
import sh.tamga.sdk.support.MlDsaKey;

class MachineFileTest {

  /** Year 2286 -- past any {@code exp} these hand-built payloads carry. */
  private static final long FAR_FUTURE_UNIX_SECONDS = 10_000_000_000L;

  private static MlDsaKey generateKey() {
    return MlDsaKey.generate();
  }

  private static KeyPair generateP256KeyPair() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    return generator.generateKeyPair();
  }

  @Test
  void verifySucceedsForValidMlDsaSignedFile() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson("fp-abc123");
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signMachine(enc, key);
    String pem = CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false));

    MachineFile file = MachineFile.parse(pem);
    byte[] publicKey = key.publicKey();

    assertThat(file.verify(LicenseScheme.ML_DSA_87_SIGN, publicKey)).isTrue();
  }

  @Test
  void verifyReturnsFalseForWrongPublicKey() {
    MlDsaKey key = generateKey();
    MlDsaKey other = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson("fp-abc123");
    String enc = CheckoutFixture.plainEnc(json);
    String pem = CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, key),
        CheckoutFixture.alg(false));

    assertThat(MachineFile.parse(pem).verify(LicenseScheme.ML_DSA_87_SIGN, other.publicKey()))
        .isFalse();
  }

  /** A P-256 key from before the migration is not an ML-DSA-87 key and verifies nothing. */
  @Test
  void verifyReturnsFalseForP256PublicKey() throws Exception {
    KeyPair p256 = generateP256KeyPair();
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson("fp-abc123");
    String enc = CheckoutFixture.plainEnc(json);
    String pem = CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, key),
        CheckoutFixture.alg(false));

    assertThat(MachineFile.parse(pem)
        .verify(LicenseScheme.ML_DSA_87_SIGN, p256.getPublic().getEncoded())).isFalse();
  }

  /** A NULL scheme is the server's spelling of the default, so the guard lets it through. */
  @Test
  void verifyTreatsNullSchemeAsTheMlDsaDefault() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson("fp-abc123");
    String enc = CheckoutFixture.plainEnc(json);
    String pem = CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, key),
        CheckoutFixture.alg(false));

    assertThat(MachineFile.parse(pem).verify(null, key.publicKey())).isTrue();
  }

  /**
   * Every scheme other than ML-DSA-87 -- a removed one, or one this SDK does not know -- is refused
   * with an error, never verified and never read as the default.
   */
  @Test
  void verifyThrowsForAnySchemeOtherThanMlDsa87() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson("fp-abc123");
    String enc = CheckoutFixture.plainEnc(json);
    String pem = CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, key),
        CheckoutFixture.alg(false));
    MachineFile file = MachineFile.parse(pem);
    byte[] publicKey = key.publicKey();

    assertThatThrownBy(() -> file.verify(LicenseScheme.UNKNOWN, publicKey))
        .isInstanceOf(TamgaCheckoutException.SchemeNotSupportedException.class);
    assertThatThrownBy(() -> file.verify(LicenseScheme.fromWireValue("ED25519_SIGN"), publicKey))
        .isInstanceOf(TamgaCheckoutException.SchemeNotSupportedException.class);
    assertThatThrownBy(() -> file.verify(LicenseScheme.fromWireValue("RSA_2048_JWT_RS256"),
        publicKey)).isInstanceOf(TamgaCheckoutException.SchemeNotSupportedException.class);
  }

  /** The alg is matched exactly; every earlier algorithm and any variant are refused. */
  @Test
  void verifyThrowsForAnyAlgOtherThanTheTwoMlDsaForms() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson("fp-abc123");
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signMachine(enc, key);
    byte[] publicKey = key.publicKey();

    for (String alg : new String[] {"base64+ed25519+v2", "base64+ecdsa-p256+v2",
        "aes-256-gcm+ecdsa-p256+v2", "base64+rsa-sha256+v2", "base64+rsa-pss-sha256+v2",
        "base64+ecdsa-p384-sha384+v2", "aes-256-gcm+ecdsa-p384-sha384+v2", "base64+ecdsa-p384",
        "base64+ecdsa-p384-sha384", "base64+ml-dsa-87+v2", "BASE64+ML-DSA-87", "base64+ml-dsa-65",
        "ml-dsa-87", "", "garbage"}) {
      MachineFile file = MachineFile.parse(CheckoutFixture.wrapMachinePem(enc, sig, alg));

      assertThatThrownBy(() -> file.verify(LicenseScheme.ML_DSA_87_SIGN, publicKey)).as(alg)
          .isInstanceOf(TamgaCheckoutException.UnsupportedAlgorithmException.class);
    }
  }

  @Test
  void signatureOfTheWrongLengthDoesNotVerify() {
    MlDsaKey key = generateKey();
    String enc = CheckoutFixture.plainEnc(CheckoutFixture.machinePayloadJson("fp-abc123"));
    byte[] signature = key.sign(enc.getBytes(StandardCharsets.UTF_8),
        MlDsa87.Context.MACHINE_FILE);

    for (int length : new int[] {64, 96, 4626, 4628}) {
      String sig = Base64.getEncoder().encodeToString(java.util.Arrays.copyOf(signature, length));
      MachineFile file = MachineFile.parse(
          CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false)));

      assertThat(file.verify(LicenseScheme.ML_DSA_87_SIGN, key.publicKey())).as("" + length)
          .isFalse();
    }
  }

  /**
   * CRITICAL regression (mirrors {@code LicenseFileTest}'s equivalent): the signature must cover
   * {@code enc}'s base64 STRING bytes, not the decoded payload bytes -- the single most common
   * implementation mistake across this SDK family, and {@code MachineFile.verify}'s message-bytes
   * extraction is a separate call site from {@code LicenseFile}'s, so it needs its own regression
   * rather than relying on the sibling type's test to stand in for it.
   */
  @Test
  void verifyFailsWhenSignatureWasComputedOverDecodedBytesNotEncsBase64StringBytes() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson("fp-abc123");
    String enc = CheckoutFixture.plainEnc(json);

    // Deliberately sign the DECODED bytes (json) instead of enc's string bytes.
    String sig = Base64.getEncoder().encodeToString(key.sign(json, MlDsa87.Context.MACHINE_FILE));
    String pem = CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false));

    MachineFile file = MachineFile.parse(pem);
    byte[] publicKey = key.publicKey();

    assertThat(file.verify(LicenseScheme.ML_DSA_87_SIGN, publicKey)).isFalse();
  }

  @Test
  void verifyAndDecryptDecodesEveryMachineField() {
    MlDsaKey signingKey = generateKey();
    String fingerprint = "full-fields-fingerprint";
    byte[] json = CheckoutFixture.fullMachinePayloadJson(fingerprint);
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signMachine(enc, signingKey);
    String pem = CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false));

    MachineFile file = MachineFile.parse(pem);
    byte[] publicKey = signingKey.publicKey();
    Machine machine = file.verifyAndDecrypt(LicenseScheme.ML_DSA_87_SIGN, publicKey,
        "unused-for-plain", fingerprint);

    assertThat(machine.id()).isEqualTo("mach_123");
    assertThat(machine.fingerprint()).isEqualTo(fingerprint);
    assertThat(machine.name()).isEqualTo("build-server-01");
    assertThat(machine.platform()).isEqualTo("linux-x86_64");
    assertThat(machine.heartbeatStatus()).isEqualTo(HeartbeatStatus.ALIVE);
    assertThat(machine.lastHeartbeatAt()).isNotNull();
    assertThat(machine.lastCheckOutAt()).isNotNull();
    assertThat(machine.metadata()).containsEntry("region", "eu-west-1");
    assertThat(machine.metadata()).containsEntry("cores", 8);
    assertThat(machine.metadata()).containsEntry("gpu", false);
  }

  @Test
  void verifyAndDecryptReturnsMachineForValidPlainFile() {
    MlDsaKey signingKey = generateKey();
    String fingerprint = "plain-fingerprint-xyz";
    byte[] json = CheckoutFixture.machinePayloadJson(fingerprint);
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signMachine(enc, signingKey);
    String pem = CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false));

    MachineFile file = MachineFile.parse(pem);
    byte[] publicKey = signingKey.publicKey();
    Machine machine = file.verifyAndDecrypt(LicenseScheme.ML_DSA_87_SIGN, publicKey,
        "unused-for-plain", fingerprint);

    assertThat(machine.id()).isEqualTo("mach_123");
    assertThat(machine.fingerprint()).isEqualTo(fingerprint);
  }

  @Test
  void verifyAndDecryptThrowsSignatureVerificationExceptionForWrongPublicKey() {
    MlDsaKey signingKey = generateKey();
    MlDsaKey otherKey = generateKey();
    String fingerprint = "fp-abc123";
    byte[] json = CheckoutFixture.machinePayloadJson(fingerprint);
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signMachine(enc, signingKey);
    String pem = CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false));

    MachineFile file = MachineFile.parse(pem);
    byte[] wrongPublicKey = otherKey.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(LicenseScheme.ML_DSA_87_SIGN, wrongPublicKey,
        "unused-for-plain", fingerprint))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void verifyAndDecryptReturnsMachineForValidEncryptedFile() {
    MlDsaKey signingKey = generateKey();
    String licenseKey = "TAMGA-LICENSE-KEY";
    String fingerprint = "machine-fingerprint-xyz";
    byte[] aesKey = Hkdf.deriveMachineFileKey(licenseKey, fingerprint);
    byte[] json = CheckoutFixture.machinePayloadJson(fingerprint);
    String enc = CheckoutFixture.machineEncryptedEnc(json, aesKey);
    String sig = CheckoutFixture.signMachine(enc, signingKey);
    String pem = CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(true));

    MachineFile file = MachineFile.parse(pem);
    byte[] publicKey = signingKey.publicKey();
    Machine machine = file.verifyAndDecrypt(LicenseScheme.ML_DSA_87_SIGN, publicKey, licenseKey,
        fingerprint);

    assertThat(machine.id()).isEqualTo("mach_123");
    assertThat(machine.fingerprint()).isEqualTo(fingerprint);
  }

  /**
   * GOTCHA regression: machine-file decryption binds BOTH the license key AND the fingerprint via
   * HKDF's {@code info} parameter -- a correct license key with the wrong fingerprint must still
   * fail closed.
   */
  @Test
  void verifyAndDecryptThrowsDecryptionExceptionForWrongFingerprintOnEncryptedFile() {
    MlDsaKey signingKey = generateKey();
    String licenseKey = "TAMGA-LICENSE-KEY";
    String realFingerprint = "real-fingerprint";
    byte[] aesKey = Hkdf.deriveMachineFileKey(licenseKey, realFingerprint);
    byte[] json = CheckoutFixture.machinePayloadJson(realFingerprint);
    String enc = CheckoutFixture.machineEncryptedEnc(json, aesKey);
    String sig = CheckoutFixture.signMachine(enc, signingKey);
    String pem = CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(true));

    MachineFile file = MachineFile.parse(pem);
    byte[] publicKey = signingKey.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(LicenseScheme.ML_DSA_87_SIGN, publicKey,
        licenseKey, "wrong-fingerprint"))
        .isInstanceOf(TamgaCheckoutException.DecryptionException.class);
  }

  @Test
  void parseThrowsForMissingBeginMarker() {
    assertThatThrownBy(() -> MachineFile.parse("not a pem file\n-----END MACHINE FILE-----"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void parseThrowsForMissingEndMarker() {
    assertThatThrownBy(() -> MachineFile.parse("-----BEGIN MACHINE FILE-----\nnot a pem file"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void parseThrowsForMalformedBase64Body() {
    String pem = "-----BEGIN MACHINE FILE-----\nnot valid base64!!!\n-----END MACHINE FILE-----";

    assertThatThrownBy(() -> MachineFile.parse(pem))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void parseThrowsForMalformedCertificateJson() {
    byte[] notCertificate = "not a certificate".getBytes(StandardCharsets.UTF_8);
    String body = Base64.getEncoder().encodeToString(notCertificate);
    String pem = "-----BEGIN MACHINE FILE-----\n" + body + "\n-----END MACHINE FILE-----";

    assertThatThrownBy(() -> MachineFile.parse(pem))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void verifyReturnsFalseForMalformedBase64Signature() {
    MlDsaKey key = generateKey();
    String pem = CheckoutFixture.wrapMachinePem("AA==", "not valid base64!!!",
        CheckoutFixture.alg(false));

    MachineFile file = MachineFile.parse(pem);
    byte[] publicKey = key.publicKey();

    assertThat(file.verify(LicenseScheme.ML_DSA_87_SIGN, publicKey)).isFalse();
  }

  @Test
  void verifyAndDecryptThrowsForMalformedEncBase64() {
    MlDsaKey key = generateKey();
    String enc = "not valid base64!!!";
    String sig = CheckoutFixture.signMachine(enc, key);
    String pem = CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false));

    MachineFile file = MachineFile.parse(pem);
    byte[] publicKey = key.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(LicenseScheme.ML_DSA_87_SIGN, publicKey,
        "unused", "unused"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void verifyAndDecryptThrowsForMalformedPayloadJson() {
    MlDsaKey key = generateKey();
    byte[] notResourceJson = "not resource json".getBytes(StandardCharsets.UTF_8);
    String enc = Base64.getEncoder().encodeToString(notResourceJson);
    String sig = CheckoutFixture.signMachine(enc, key);
    String pem = CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false));

    MachineFile file = MachineFile.parse(pem);
    byte[] publicKey = key.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(LicenseScheme.ML_DSA_87_SIGN, publicKey,
        "unused", "unused"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  /**
   * An encrypted {@code enc} is {@code "<nonce_b64>.<ciphertext_b64>"}. Every structurally invalid
   * shape of that must be rejected as a format error, not smuggled into the cipher: a single blob
   * with no separator (what this SDK used to expect, and what the server's own stale doc comment
   * still describes), more than one separator, a nonce that is not 12 bytes, and a ciphertext with
   * no room for the 16-byte authentication tag.
   */
  @Test
  void verifyAndDecryptThrowsForStructurallyInvalidEncryptedPayload() {
    MlDsaKey key = generateKey();
    byte[] publicKey = key.publicKey();
    String twelveBytes = Base64.getEncoder().encodeToString(new byte[12]);
    String[] malformed = {
        Base64.getEncoder().encodeToString(new byte[64]),
        twelveBytes + "." + twelveBytes + "." + twelveBytes,
        "." + twelveBytes,
        twelveBytes + ".",
        Base64.getEncoder().encodeToString(new byte[8]) + "." + twelveBytes,
        twelveBytes + "." + Base64.getEncoder().encodeToString(new byte[4]),
    };

    for (String enc : malformed) {
      String sig = CheckoutFixture.signMachine(enc, key);
      MachineFile file = MachineFile.parse(
          CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(true)));
      assertThatThrownBy(() -> file.verifyAndDecrypt(LicenseScheme.ML_DSA_87_SIGN, publicKey,
          "unused", "unused"))
          .describedAs("enc '%s' must be rejected", enc)
          .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    }
  }

  /**
   * The strict base64 decoder is load-bearing for the dot-separated {@code enc}, so pin it.
   *
   * <p>Reading {@code enc} as a single blob is wrong on every platform, but whether it FAILS
   * depends on the decoder. A 12-byte nonce always encodes to exactly 16 unpadded base64
   * characters, so {@code nonce_b64 + cipher_b64} is always a multiple of 4: a decoder that
   * ignores out-of-alphabet characters drops the {@code '.'} and reconstructs
   * {@code nonce || ciphertext || tag} byte-for-byte, and the old 12-byte slice then lands
   * correctly by accident. That is why the CPython and Node SDKs in this fleet appeared to work
   * while implementing the same misreading. Java is where it was visible only because {@code
   * java.util.Base64.getDecoder()} rejects the separator.
   *
   * <p>Swapping {@code Base64Codec} to {@code getMimeDecoder()} -- a plausible "be liberal in what
   * you accept" refactor -- would re-hide that and quietly soften every nonce/ciphertext guard
   * around it. This test fails if anyone does.
   */
  @Test
  void base64DecodingIsStrictSoJunkInsideEncIsRejectedNotIgnored() {
    // The exact shape the accidental-success mechanism depends on.
    assertThat(Base64Codec.decodeOrNull("AAAAAAAAAAAAAAAA.AAAA")).isNull();
    assertThat(Base64Codec.decodeOrNull("AAAA AAAA")).isNull();

    MlDsaKey key = generateKey();
    byte[] aesKey = Hkdf.deriveMachineFileKey("TAMGA-LICENSE-KEY", "fp-abc123");
    byte[] json = CheckoutFixture.machinePayloadJson("fp-abc123");
    String valid = CheckoutFixture.machineEncryptedEnc(json, aesKey);
    int separator = valid.indexOf('.');
    // A junk character inside the ciphertext half: a lenient decoder would silently skip it and
    // hand back plaintext, so reaching anything other than a format error means the decoder went
    // lenient.
    String enc = valid.substring(0, separator + 3) + "*" + valid.substring(separator + 3);
    String sig = CheckoutFixture.signMachine(enc, key);

    MachineFile file =
        MachineFile.parse(CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(true)));
    byte[] publicKey = key.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(LicenseScheme.ML_DSA_87_SIGN, publicKey,
        "TAMGA-LICENSE-KEY", "fp-abc123"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  /**
   * A pre-v2 payload has no signed {@code meta}, so there is nothing to enforce {@code exp}
   * against. Rejecting it is the second line of defence behind the {@code alg} gate.
   */
  @Test
  void verifyAndDecryptThrowsForPayloadWithNoSignedClaims() {
    MlDsaKey key = generateKey();
    byte[] noClaims = ("{\"data\":{\"id\":\"mach_123\",\"type\":\"machines\",\"attributes\":{"
        + "\"fingerprint\":\"fp-abc123\"}}}").getBytes(StandardCharsets.UTF_8);
    String enc = CheckoutFixture.plainEnc(noClaims);
    String sig = CheckoutFixture.signMachine(enc, key);

    MachineFile file =
        MachineFile.parse(CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false)));
    byte[] publicKey = key.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(LicenseScheme.ML_DSA_87_SIGN, publicKey,
        "unused", "unused"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  /**
   * {@code exp} is optional by design -- a checkout made without a {@code ttl} produces a file
   * that genuinely never expires. An absent claim is legitimate, not an error.
   */
  @Test
  void verifyWithClaimsAcceptsFilesThatCarryNoExpiry() {
    MlDsaKey key = generateKey();
    byte[] json = CheckoutFixture.machinePayloadJson("fp-abc123", null);
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signMachine(enc, key);

    MachineFile file =
        MachineFile.parse(CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false)));
    Machine.MachineWithClaims result = file.verifyWithClaims(LicenseScheme.ML_DSA_87_SIGN,
        key.publicKey(), "unused", "fp-abc123", FAR_FUTURE_UNIX_SECONDS);

    assertThat(result.claims().expiresAt()).isNull();
    assertThat(result.claims().issuedAt()).isEqualTo(1767225600L);
    assertThat(result.claims().id()).isEqualTo("test-jti");
    assertThat(result.claims().keyId()).isEqualTo("test-kid");
    assertThat(result.machine().fingerprint()).isEqualTo("fp-abc123");
  }

  /**
   * The no-timestamp overload enforces expiry too -- it is not an opt-in the caller can skip by
   * choosing the shorter signature.
   */
  @Test
  void verifyAndDecryptEnforcesExpiryAgainstTheSystemClock() {
    MlDsaKey key = generateKey();
    long longExpired = 1_000_000_000L;
    byte[] json = CheckoutFixture.machinePayloadJson("fp-abc123", longExpired);
    String enc = CheckoutFixture.plainEnc(json);
    String sig = CheckoutFixture.signMachine(enc, key);

    MachineFile file =
        MachineFile.parse(CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false)));
    byte[] publicKey = key.publicKey();

    assertThatThrownBy(() -> file.verifyAndDecrypt(LicenseScheme.ML_DSA_87_SIGN, publicKey,
        "unused", "fp-abc123"))
        .isInstanceOf(TamgaCheckoutException.LicenseFileExpiredException.class)
        .hasMessageContaining(String.valueOf(longExpired));
  }

  @Test
  void validateTtlAcceptsValuesWithinValidRange() {
    MachineFile.validateTtl(1);
    MachineFile.validateTtl(MachineFile.MAX_TTL_SECONDS);
  }

  @Test
  void validateTtlRejectsZeroNegativeAndOverMaxValues() {
    int[] invalidValues = {0, -1, MachineFile.MAX_TTL_SECONDS + 1};
    for (int invalid : invalidValues) {
      assertThatThrownBy(() -> MachineFile.validateTtl(invalid))
          .isInstanceOf(TamgaCheckoutException.TtlInvalidException.class);
    }
  }

  // ------------------------------------------- the caller's kind picks the context, not the file

  /**
   * A genuine licence file -- same key, valid signature -- handed to the machine-file reader. As
   * it is, its {@code BEGIN LICENSE FILE} label is refused; relabelled, the signature was made
   * under {@code tamga/license-file/v1} and fails under {@code tamga/machine-file/v1}.
   */
  @Test
  void genuineLicenceFileIsRejectedByTheMachineFileReader() {
    MlDsaKey key = generateKey();
    String enc = CheckoutFixture.plainEnc(
        CheckoutFixture.licensePayloadJson("K", null, key.keyId()));
    String sig = CheckoutFixture.signLicense(enc, key);

    assertThatThrownBy(() -> MachineFile.parse(
        CheckoutFixture.wrapLicensePem(enc, sig, CheckoutFixture.alg(false))))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);

    MachineFile relabelled =
        MachineFile.parse(CheckoutFixture.wrapMachinePem(enc, sig, CheckoutFixture.alg(false)));
    assertThat(relabelled.verify(LicenseScheme.ML_DSA_87_SIGN, key.publicKey())).isFalse();
    assertThatThrownBy(() -> relabelled.verifyWithClaims(
        SigningKeySet.ofPublicKeys(Base64.getEncoder().encodeToString(key.publicKey())), "K",
        "fp", FAR_FUTURE_UNIX_SECONDS))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }
}
