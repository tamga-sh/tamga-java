package sh.tamga.sdk.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.LicenseFile;
import sh.tamga.sdk.checkout.LicenseVerifyOptions;
import sh.tamga.sdk.checkout.MachineFile;
import sh.tamga.sdk.checkout.MachineVerifyOptions;
import sh.tamga.sdk.checkout.OfflineCheckout;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.checkout.VerifiedLicenseAndMachine;
import sh.tamga.sdk.checkout.VerifiedLicenseFile;
import sh.tamga.sdk.checkout.VerifiedMachineFile;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.testing.TestPayloads.LicensePayload;
import sh.tamga.sdk.testing.TestPayloads.MachinePayload;

class TestFilesTest {

  private static final String KEY = TestPayloads.DEFAULT_LICENSE_KEY;
  private static final String FINGERPRINT = TestPayloads.DEFAULT_FINGERPRINT;
  private static final ObjectMapper JSON = new ObjectMapper();

  private final TestSigningKey signer = TestSigningKey.generate();
  private final SigningKeySet keys = TestKeySets.active(signer);

  private VerifiedLicenseFile verifyLicense(String pem) {
    return LicenseFile.parse(pem).verifyWithClaims(keys, KEY, LicenseVerifyOptions.defaults());
  }

  private VerifiedMachineFile verifyMachine(String pem) {
    return MachineFile.parse(pem).verifyWithClaims(keys, KEY, FINGERPRINT,
        MachineVerifyOptions.defaults());
  }

  @Test
  void plainLicenseFileVerifiesThroughThePublicReader() {
    String pem = TestFiles.plainLicenseFile(signer, TestPayloads.license());

    assertThat(pem).startsWith("-----BEGIN LICENSE FILE-----\n")
        .endsWith("\n-----END LICENSE FILE-----");
    VerifiedLicenseFile verified = verifyLicense(pem);
    assertThat(verified.license().id()).isEqualTo(TestPayloads.DEFAULT_LICENSE_ID);
    assertThat(verified.license().key()).isEqualTo(KEY);
    assertThat(verified.license().productId()).isEqualTo(TestPayloads.DEFAULT_PRODUCT_ID);
    assertThat(verified.license().policyId()).isEqualTo(TestPayloads.DEFAULT_POLICY_ID);
    assertThat(verified.license().suspended()).isFalse();
    assertThat(verified.license().entitlements()).isEmpty();
    assertThat(verified.key().keyId()).isEqualTo(signer.keyId());
    assertThat(verified.claims().keyId()).isEqualTo(signer.keyId());
  }

  @Test
  void encryptedLicenseFileVerifiesAndDecryptsWithTheLicenseKey() {
    String pem = TestFiles.encryptedLicenseFile(signer, TestPayloads.license()
        .entitlements("PRO", "EXPORT").expiry(Instant.parse("2099-01-01T00:00:00Z")));

    VerifiedLicenseFile verified = LicenseFile.parse(pem).verifyWithClaims(keys, KEY,
        LicenseVerifyOptions.builder().requireEncrypted(true).requireExpiry(true).build());

    assertThat(verified.license().entitlements()).containsExactly("PRO", "EXPORT");
    assertThat(verified.license().expiry()).isEqualTo(Instant.parse("2099-01-01T00:00:00Z"));
    assertThat(pem).doesNotContain(KEY);
  }

  @Test
  void encryptedLicenseFileIsNotReadableWithAnotherLicenseKey() {
    String pem = TestFiles.encryptedLicenseFile(signer, TestPayloads.license());

    assertThatThrownBy(() -> LicenseFile.parse(pem).verifyWithClaims(keys, "ANOTHER-KEY",
        LicenseVerifyOptions.defaults())).isInstanceOf(TamgaCheckoutException.class);
  }

  @Test
  void everyPayloadFieldIsOverridable() {
    long issued = Instant.now().getEpochSecond();
    LicensePayload payload = TestPayloads.license().id("lic-x").key("K-1").productId("prod-x")
        .policyId("pol-x").suspended(true).issuedAt(issued).expiresAt(null).jti("jti-x")
        .kid("0123456789abcdef").attribute("name", "Seat").attribute("status", "SUSPENDED");

    VerifiedLicenseFile verified = LicenseFile.parse(TestFiles.plainLicenseFile(signer, payload))
        .verifyWithClaims(keys, "K-1", LicenseVerifyOptions.builder()
            .enforceLicenseState(false).build());

    assertThat(verified.license().id()).isEqualTo("lic-x");
    assertThat(verified.license().productId()).isEqualTo("prod-x");
    assertThat(verified.license().policyId()).isEqualTo("pol-x");
    assertThat(verified.license().suspended()).isTrue();
    assertThat(verified.license().name()).isEqualTo("Seat");
    assertThat(verified.claims().issuedAt()).isEqualTo(issued);
    assertThat(verified.claims().expiresAt()).isNull();
    assertThat(verified.claims().id()).isEqualTo("jti-x");
    assertThat(verified.claims().keyId()).isEqualTo("0123456789abcdef");
  }

  @Test
  void expiredAndSuspendedFileAreRefusedByTheVerifierNotByTheBuilder() {
    long now = Instant.now().getEpochSecond();
    String expired = TestFiles.plainLicenseFile(signer,
        TestPayloads.license().issuedAt(now - 7200).expiresAt(now - 3600));
    String suspended = TestFiles.plainLicenseFile(signer, TestPayloads.license().suspended(true));

    assertThatThrownBy(() -> verifyLicense(expired))
        .isInstanceOf(TamgaCheckoutException.LicenseFileExpiredException.class);
    assertThatThrownBy(() -> verifyLicense(suspended))
        .isInstanceOf(TamgaCheckoutException.LicenseSuspendedException.class);
  }

  @Test
  void plainMachineFileVerifiesThroughThePublicReader() {
    String pem = TestFiles.plainMachineFile(signer, TestPayloads.machine());

    assertThat(pem).startsWith("-----BEGIN MACHINE FILE-----\n")
        .endsWith("\n-----END MACHINE FILE-----");
    VerifiedMachineFile verified = verifyMachine(pem);
    assertThat(verified.machine().id()).isEqualTo(TestPayloads.DEFAULT_MACHINE_ID);
    assertThat(verified.machine().fingerprint()).isEqualTo(FINGERPRINT);
    assertThat(verified.machine().licenseId()).isEqualTo(TestPayloads.DEFAULT_LICENSE_ID);
    assertThat(verified.machine().policyId()).isEqualTo(TestPayloads.DEFAULT_POLICY_ID);
    assertThat(verified.key().keyId()).isEqualTo(signer.keyId());
  }

  @Test
  void encryptedMachineFileNeedsTheLicenseKeyAndTheFingerprint() {
    String pem = TestFiles.encryptedMachineFile(signer, TestPayloads.machine()
        .attribute("name", "build-01"), KEY);

    VerifiedMachineFile verified = MachineFile.parse(pem).verifyWithClaims(keys, KEY, FINGERPRINT,
        MachineVerifyOptions.builder().requireEncrypted(true).requireExpiry(true).build());

    assertThat(verified.machine().name()).isEqualTo("build-01");
    assertThatThrownBy(() -> MachineFile.parse(pem).verifyWithClaims(keys, "ANOTHER-KEY",
        FINGERPRINT, MachineVerifyOptions.defaults())).isInstanceOf(TamgaCheckoutException.class);
    assertThatThrownBy(() -> MachineFile.parse(pem).verifyWithClaims(keys, KEY, "another-fp",
        MachineVerifyOptions.defaults())).isInstanceOf(TamgaCheckoutException.class);
  }

  @Test
  void licenseAndMachinePairVerifiesTogether() {
    String license = TestFiles.encryptedLicenseFile(signer, TestPayloads.license());
    String machine = TestFiles.encryptedMachineFile(signer, TestPayloads.machine(), KEY);

    VerifiedLicenseAndMachine pair = OfflineCheckout.verifyLicenseAndMachine(license, machine,
        KEY, FINGERPRINT, keys, LicenseVerifyOptions.builder().requireEncrypted(true).build());

    assertThat(pair.machine().machine().licenseId()).isEqualTo(pair.license().license().id());
  }

  @Test
  void machineOfAnotherLicenseIsRefusedAsPair() {
    String license = TestFiles.plainLicenseFile(signer, TestPayloads.license());
    String machine = TestFiles.plainMachineFile(signer,
        TestPayloads.machine().licenseId("01936f3e-0000-7000-8000-00000000b999"));

    assertThatThrownBy(() -> OfflineCheckout.verifyLicenseAndMachine(license, machine, KEY,
        FINGERPRINT, keys)).isInstanceOf(TamgaCheckoutException.LicenseMismatchException.class);
  }

  @Test
  void rawPayloadOverloadsSignTheJsonAsGiven() {
    byte[] licenseJson = TestPayloads.license().key("RAW-KEY").toJson();
    byte[] machineJson = TestPayloads.machine().fingerprint("raw-fp").toJson();

    assertThat(LicenseFile.parse(TestFiles.plainLicenseFile(signer, licenseJson))
        .verifyWithClaims(keys, "RAW-KEY", LicenseVerifyOptions.defaults()).license().key())
        .isEqualTo("RAW-KEY");
    assertThat(LicenseFile.parse(TestFiles.encryptedLicenseFile(signer, licenseJson, "RAW-KEY"))
        .verifyWithClaims(keys, "RAW-KEY", LicenseVerifyOptions.defaults()).license().key())
        .isEqualTo("RAW-KEY");
    assertThat(MachineFile.parse(TestFiles.plainMachineFile(signer, machineJson))
        .verifyWithClaims(keys, KEY, "raw-fp", MachineVerifyOptions.defaults())
        .machine().fingerprint()).isEqualTo("raw-fp");
    assertThat(MachineFile.parse(
        TestFiles.encryptedMachineFile(signer, machineJson, "RAW-KEY", "raw-fp"))
        .verifyWithClaims(keys, "RAW-KEY", "raw-fp", MachineVerifyOptions.defaults())
        .machine().fingerprint()).isEqualTo("raw-fp");
  }

  @Test
  void malformedRawPayloadIsSignedAndThenRefusedByTheVerifier() {
    String pem = TestFiles.plainLicenseFile(signer,
        "{\"data\":{\"attributes\":{}}}".getBytes(StandardCharsets.UTF_8));

    assertThatThrownBy(() -> verifyLicense(pem))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void fileSignedUnderAnyOtherContextIsRefused() {
    for (MlDsa87.Context wrong : new MlDsa87.Context[] {MlDsa87.Context.MACHINE_FILE,
        MlDsa87.Context.OFFLINE_PROOF, MlDsa87.Context.VALIDATION_RESPONSE}) {
      String license = TestFiles.assemble(signer, wrong.bytes(), "LICENSE FILE",
          Base64.getEncoder().encodeToString(TestPayloads.license().toJson()),
          "base64+ml-dsa-87");

      assertThatThrownBy(() -> verifyLicense(license))
          .describedAs("licence file signed under %s", wrong)
          .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
    }
    String emptyContext = TestFiles.encryptedMachine(signer, new byte[0],
        TestPayloads.machine().toJson(), KEY, FINGERPRINT);
    String licenseContext = TestFiles.encryptedMachine(signer,
        MlDsa87.Context.LICENSE_FILE.bytes(), TestPayloads.machine().toJson(), KEY, FINGERPRINT);

    assertThatThrownBy(() -> verifyMachine(emptyContext))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
    assertThatThrownBy(() -> verifyMachine(licenseContext))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void machineFileIsNotAcceptedAsLicenseFileAndTheOtherWayRound() {
    String machine = TestFiles.plainMachineFile(signer, TestPayloads.machine());
    String license = TestFiles.plainLicenseFile(signer, TestPayloads.license());

    assertThatThrownBy(() -> LicenseFile.parse(machine)).isInstanceOf(
        TamgaCheckoutException.class);
    assertThatThrownBy(() -> MachineFile.parse(license)).isInstanceOf(
        TamgaCheckoutException.class);
  }

  @Test
  void tamperedFileIsRefused() {
    String plain = tamperedEnc(TestFiles.plainLicenseFile(signer, TestPayloads.license()));
    String encrypted = tamperedEnc(TestFiles.encryptedLicenseFile(signer,
        TestPayloads.license()));
    String machine = tamperedEnc(TestFiles.plainMachineFile(signer, TestPayloads.machine()));

    assertThatThrownBy(() -> verifyLicense(plain))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
    assertThatThrownBy(() -> verifyLicense(encrypted))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
    assertThatThrownBy(() -> verifyMachine(machine))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void fileSignedByAnotherKeyIsRefused() {
    String pem = TestFiles.plainLicenseFile(TestSigningKey.generate(), TestPayloads.license());
    String machine = TestFiles.plainMachineFile(TestSigningKey.generate(),
        TestPayloads.machine());

    assertThatThrownBy(() -> verifyLicense(pem))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
    assertThatThrownBy(() -> verifyMachine(machine))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void encryptedBuildersRequireTheirKeyMaterial() {
    byte[] json = TestPayloads.license().toJson();

    assertThatThrownBy(() -> TestFiles.encryptedLicenseFile(signer, json, null))
        .isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> TestFiles.encryptedMachineFile(signer, json, KEY, null))
        .isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> TestFiles.encryptedMachineFile(signer, json, null, FINGERPRINT))
        .isInstanceOf(NullPointerException.class);
  }

  /** Changes one character of the certificate's {@code enc}, keeping its signature. */
  private static String tamperedEnc(String pem) {
    try {
      String[] lines = pem.split("\n");
      ObjectNode certificate = (ObjectNode) JSON.readTree(Base64.getDecoder().decode(lines[1]));
      char[] enc = certificate.get("enc").asText().toCharArray();
      int at = enc.length / 2;
      enc[at] = enc[at] == 'A' ? 'B' : 'A';
      certificate.put("enc", new String(enc));
      return lines[0] + "\n" + Base64.getEncoder().encodeToString(
          JSON.writeValueAsBytes(certificate)) + "\n" + lines[2];
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
