package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import sh.tamga.sdk.crypto.Hkdf;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.LicenseScheme;
import sh.tamga.sdk.support.CheckoutFixture;
import sh.tamga.sdk.support.MlDsaKey;

/**
 * Inputs the caller supplies (a null PEM, license key or fingerprint, a negative clock) and signed
 * payloads that are well signed but not strictly well formed. Each is a documented SDK exception,
 * never a NullPointerException, never an escaping parser exception and never a skipped check.
 */
class OfflineFileInputsTest {

  private static final MlDsaKey SIGNER = MlDsaKey.generate();
  private static final String LICENSE_KEY = "TAMGA-INPUTS-TEST";
  private static final String FINGERPRINT = "fp-inputs";
  private static final long NOW = 1_767_225_600L;

  private static SigningKeySet keys() {
    return SigningKeySet.ofPublicKeys(SIGNER.publicKeyBase64());
  }

  private static String licensePem(String json) {
    String enc = CheckoutFixture.plainEnc(json.getBytes(StandardCharsets.UTF_8));
    return CheckoutFixture.wrapLicensePem(enc, CheckoutFixture.signLicense(enc, SIGNER),
        CheckoutFixture.alg(false));
  }

  private static String plainLicensePem() {
    return licensePem(new String(CheckoutFixture.licensePayloadJson(LICENSE_KEY),
        StandardCharsets.UTF_8));
  }

  private static String machinePem(String json) {
    String enc = CheckoutFixture.plainEnc(json.getBytes(StandardCharsets.UTF_8));
    return CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, SIGNER),
        CheckoutFixture.alg(false));
  }

  private static String plainMachinePem() {
    return machinePem(new String(CheckoutFixture.machinePayloadJson(FINGERPRINT),
        StandardCharsets.UTF_8));
  }

  private static String encryptedMachinePem() {
    String enc = CheckoutFixture.machineEncryptedEnc(
        CheckoutFixture.machinePayloadJson(FINGERPRINT),
        Hkdf.deriveMachineFileKey(LICENSE_KEY, FINGERPRINT));
    return CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.signMachine(enc, SIGNER),
        CheckoutFixture.alg(true));
  }

  private static void assertThrowsExactly(Class<? extends Throwable> type,
      ThrowingCallable... calls) {
    for (ThrowingCallable call : calls) {
      assertThatThrownBy(call).isExactlyInstanceOf(type);
    }
  }

  // ------------------------------------------------------------------- null PEM

  @Test
  void nullPemIsFormatErrorNotNullPointer() {
    assertThatThrownBy(() -> LicenseFile.parse(null))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessage("The offline file is null; expected a '-----BEGIN LICENSE FILE-----' block.");
    assertThatThrownBy(() -> MachineFile.parse(null))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessage("The offline file is null; expected a '-----BEGIN MACHINE FILE-----' block.");
  }

  // ------------------------------------------------------- null license key

  @Test
  void nullLicenseKeyIsRefusedOnEveryLicenceFileEntryPointEvenForPlainFile() {
    // A plain file used to skip the key binding when the key was null; now it never does.
    LicenseFile file = LicenseFile.parse(plainLicensePem());
    byte[] publicKey = SIGNER.publicKey();

    assertThrowsExactly(TamgaCheckoutException.LicenseKeyRequiredException.class,
        () -> file.verifyAndDecrypt(publicKey, null),
        () -> file.verifyWithClaims(publicKey, null, NOW),
        () -> file.verifyWithClaims(publicKey, null, LicenseVerifyOptions.defaults()),
        () -> file.verifyAndDecrypt(keys(), null),
        () -> file.verifyWithClaims(keys(), null, NOW),
        () -> file.verifyWithClaims(keys(), null, LicenseVerifyOptions.defaults()));
  }

  @Test
  void licenseKeyRequiredCarriesItsCodeAndTheSameFileVerifiesWithTheKey() {
    LicenseFile file = LicenseFile.parse(plainLicensePem());

    assertThatThrownBy(() -> file.verifyWithClaims(keys(), null, NOW))
        .satisfies(e -> assertThat(((TamgaCheckoutException) e).errorCode())
            .isEqualTo("LICENSE_KEY_REQUIRED"));
    assertThat(file.verifyWithClaims(keys(), LICENSE_KEY, NOW).license().key())
        .isEqualTo(LICENSE_KEY);
  }

  // -------------------------------------------------------- null fingerprint

  @Test
  void nullFingerprintIsRefusedOnEveryMachineFileEntryPoint() {
    MachineFile file = MachineFile.parse(plainMachinePem());
    byte[] publicKey = SIGNER.publicKey();
    LicenseScheme scheme = LicenseScheme.ML_DSA_87_SIGN;

    assertThrowsExactly(TamgaCheckoutException.FingerprintRequiredException.class,
        () -> file.verifyAndDecrypt(scheme, publicKey, LICENSE_KEY, null),
        () -> file.verifyWithClaims(scheme, publicKey, LICENSE_KEY, null, NOW),
        () -> file.verifyWithClaims(scheme, publicKey, LICENSE_KEY, null,
            MachineVerifyOptions.defaults()),
        () -> file.verifyAndDecrypt(keys(), LICENSE_KEY, null),
        () -> file.verifyWithClaims(keys(), LICENSE_KEY, null, NOW),
        () -> file.verifyWithClaims(keys(), LICENSE_KEY, null, MachineVerifyOptions.defaults()));
    assertThatThrownBy(() -> file.verifyWithClaims(keys(), LICENSE_KEY, null, NOW))
        .satisfies(e -> assertThat(((TamgaCheckoutException) e).errorCode())
            .isEqualTo("FINGERPRINT_REQUIRED"));
  }

  @Test
  void encryptedMachineFileNeedsTheLicenseKeyButPlainOneDoesNot() {
    assertThatThrownBy(() -> MachineFile.parse(encryptedMachinePem())
        .verifyWithClaims(keys(), null, FINGERPRINT, NOW))
        .isExactlyInstanceOf(TamgaCheckoutException.LicenseKeyRequiredException.class);
    assertThat(MachineFile.parse(plainMachinePem())
        .verifyWithClaims(keys(), null, FINGERPRINT, NOW).machine().fingerprint())
        .isEqualTo(FINGERPRINT);
  }

  // ------------------------------------------------------------ negative clock

  @Test
  void negativeClockIsRefusedRatherThanPassingEveryExpiryCheck() {
    LicenseFile licence = LicenseFile.parse(plainLicensePem());
    MachineFile machine = MachineFile.parse(plainMachinePem());

    assertThrowsExactly(IllegalArgumentException.class,
        () -> LicenseVerifyOptions.builder().nowUnixSeconds(-1),
        () -> MachineVerifyOptions.builder().nowUnixSeconds(-1),
        () -> licence.verifyWithClaims(keys(), LICENSE_KEY, -1L),
        () -> machine.verifyWithClaims(keys(), LICENSE_KEY, FINGERPRINT, -1L));
    assertThrowsExactly(IllegalStateException.class,
        () -> licence.verifyWithClaims(keys(), LICENSE_KEY,
            LicenseVerifyOptions.builder().clock(() -> -5L).build()),
        () -> machine.verifyWithClaims(keys(), LICENSE_KEY, FINGERPRINT,
            MachineVerifyOptions.builder().clock(() -> -5L).build()));
  }

  @Test
  void zeroIsValidClockValue() {
    assertThat(LicenseVerifyOptions.builder().nowUnixSeconds(0).build().now()).isZero();
    assertThat(MachineVerifyOptions.builder().nowUnixSeconds(0).build().now()).isZero();
  }

  // ------------------------------------------------------- signature encoding

  @Test
  void signatureThatIsNotBase64IsSignatureFailureOnTheKeySetPath() {
    String licenceEnc = CheckoutFixture.plainEnc(CheckoutFixture.licensePayloadJson(LICENSE_KEY));
    String machineEnc = CheckoutFixture.plainEnc(CheckoutFixture.machinePayloadJson(FINGERPRINT));
    String licence = CheckoutFixture.wrapLicensePem(licenceEnc, "!!!not base64!!!",
        CheckoutFixture.alg(false));
    String machine = CheckoutFixture.wrapMachinePem(machineEnc, "!!!not base64!!!",
        CheckoutFixture.alg(false));

    assertThatThrownBy(() -> LicenseFile.parse(licence).verifyWithClaims(keys(), LICENSE_KEY, NOW))
        .isExactlyInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
    assertThatThrownBy(() -> MachineFile.parse(machine)
        .verifyWithClaims(keys(), LICENSE_KEY, FINGERPRINT, NOW))
        .isExactlyInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  // ------------------------------------------------------------ strict JSON

  @Test
  void certificateWithDuplicatedMemberIsFormatError() {
    String json = "{\"enc\":\"e30=\",\"sig\":\"AAAA\",\"alg\":\"base64+ml-dsa-87\","
        + "\"alg\":\"aes-256-gcm+ml-dsa-87\"}";
    String body = Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));

    assertThatThrownBy(() -> LicenseFile.parse(
        "-----BEGIN LICENSE FILE-----\n" + body + "\n-----END LICENSE FILE-----"))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    assertThatThrownBy(() -> MachineFile.parse(
        "-----BEGIN MACHINE FILE-----\n" + body + "\n-----END MACHINE FILE-----"))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void certificateParseErrorNeverQuotesTheUnverifiedInput() {
    String json = "{\"enc\":\"e30=\",\"evil\\r\\nInjected: yes\":1,"
        + "\"evil\\r\\nInjected: yes\":2}";
    String body = Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));

    assertThatThrownBy(() -> LicenseFile.parse(
        "-----BEGIN LICENSE FILE-----\n" + body + "\n-----END LICENSE FILE-----"))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessage("License file certificate is not strict, well-formed JSON.");
    assertThatThrownBy(() -> MachineFile.parse(
        "-----BEGIN MACHINE FILE-----\n" + body + "\n-----END MACHINE FILE-----"))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessage("Machine file certificate is not strict, well-formed JSON.");
  }

  @Test
  void certificateWithTrailingDataIsFormatError() {
    String json = "{\"enc\":\"e30=\",\"sig\":\"AAAA\",\"alg\":\"base64+ml-dsa-87\"}{}";
    String body = Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));

    assertThatThrownBy(() -> LicenseFile.parse(
        "-----BEGIN LICENSE FILE-----\n" + body + "\n-----END LICENSE FILE-----"))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void signedLicencePayloadWithDuplicatedKeyIsFormatError() {
    // The second "key" must not quietly replace the first after the signature checked out.
    String json = new String(CheckoutFixture.licensePayloadJson(LICENSE_KEY),
        StandardCharsets.UTF_8).replace("\"suspended\":false,",
        "\"suspended\":false,\"key\":\"OTHER\",");

    assertThatThrownBy(() -> LicenseFile.parse(licensePem(json))
        .verifyWithClaims(keys(), LICENSE_KEY, NOW))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void signedMachinePayloadWithDuplicatedKeyIsFormatError() {
    String json = new String(CheckoutFixture.machinePayloadJson(FINGERPRINT),
        StandardCharsets.UTF_8).replace("\"heartbeat_status\":",
        "\"fingerprint\":\"other\",\"heartbeat_status\":");

    assertThatThrownBy(() -> MachineFile.parse(machinePem(json))
        .verifyWithClaims(keys(), LICENSE_KEY, FINGERPRINT, NOW))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {"NaN", "Infinity", "-Infinity", "99999999999999999999", "1e400",
      "1.5", "\"1767225600\"", "-1"})
  void signedIssueTimeThatIsNotNonNegativeLongIsFormatError(String iat) {
    String licence = new String(CheckoutFixture.licensePayloadJson(LICENSE_KEY),
        StandardCharsets.UTF_8).replace("\"iat\":1767225600", "\"iat\":" + iat);
    String machine = new String(CheckoutFixture.machinePayloadJson(FINGERPRINT),
        StandardCharsets.UTF_8).replace("\"iat\":1767225600", "\"iat\":" + iat);

    assertThatThrownBy(() -> LicenseFile.parse(licensePem(licence))
        .verifyWithClaims(keys(), LICENSE_KEY, NOW))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    assertThatThrownBy(() -> MachineFile.parse(machinePem(machine))
        .verifyWithClaims(keys(), LICENSE_KEY, FINGERPRINT, NOW))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void signedNullExpiryMeansTheFileNeverExpires() {
    String licence = new String(CheckoutFixture.licensePayloadJson(LICENSE_KEY, 2_000_000_000L),
        StandardCharsets.UTF_8).replace("\"exp\":2000000000", "\"exp\":null");

    assertThat(LicenseFile.parse(licensePem(licence))
        .verifyWithClaims(keys(), LICENSE_KEY, NOW).claims().expiresAt()).isNull();
  }

  @ParameterizedTest
  @ValueSource(strings = {"NaN", "99999999999999999999", "1e400", "1.5", "\"2000000000\"", "-1"})
  void signedExpiryThatIsNotNonNegativeLongIsFormatError(String exp) {
    String licence = new String(CheckoutFixture.licensePayloadJson(LICENSE_KEY, 2_000_000_000L),
        StandardCharsets.UTF_8).replace("\"exp\":2000000000", "\"exp\":" + exp);

    assertThatThrownBy(() -> LicenseFile.parse(licensePem(licence))
        .verifyWithClaims(keys(), LICENSE_KEY, NOW))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }
}
