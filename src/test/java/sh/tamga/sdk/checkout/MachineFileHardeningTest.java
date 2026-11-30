package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Collections;
import java.util.Map;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.support.OfflineFiles;

/** The machine-file bindings and the license-plus-machine entry point. */
class MachineFileHardeningTest {

  private static final long NOW = OfflineFiles.ISSUED_AT + 3600L;

  private final Ed25519PrivateKeyParameters signer = OfflineFiles.newSigningKey();
  private final SigningKeySet keys = OfflineFiles.keySetOf(signer);

  private String machine(Map<String, Object> attrs, boolean encrypted) {
    return OfflineFiles.machinePem(signer, attrs, OfflineFiles.ISSUED_AT, NOW + 1000, encrypted);
  }

  private String license(boolean encrypted) {
    return OfflineFiles.licensePem(signer, OfflineFiles.licenseAttributes(),
        OfflineFiles.ISSUED_AT, NOW + 1000, encrypted);
  }

  private LicenseVerifyOptions licenseOptions() {
    return LicenseVerifyOptions.builder().nowUnixSeconds(NOW).build();
  }

  // ---------------------------------------------------------------- B1 / B4 single file

  @Test
  void verifiedMachineFileExposesItsLicenseAndPolicyIdsAndTheRawPayload() {
    Map<String, Object> attrs = OfflineFiles.machineAttributes();
    attrs.put("owner_id", "owner-1");
    attrs.put("a_field_from_the_future", "kept");

    VerifiedMachineFile verified = MachineFile.parse(machine(attrs, false))
        .verifyWithClaims(keys, OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, NOW);

    assertThat(verified.machine().licenseId()).isEqualTo(OfflineFiles.LICENSE_ID);
    assertThat(verified.machine().policyId()).isEqualTo(OfflineFiles.POLICY_ID);
    assertThat(verified.machine().ownerId()).isEqualTo("owner-1");
    assertThat(verified.raw().path("data").path("attributes").path("a_field_from_the_future")
        .asText()).isEqualTo("kept");
  }

  @Test
  void plainMachineFileCopiedToAnotherMachineIsRefused() {
    // A plain file's signature is as good on every machine; only its fingerprint binds it.
    String pem = machine(OfflineFiles.machineAttributes(), false);

    assertThatThrownBy(() -> MachineFile.parse(pem)
        .verifyWithClaims(keys, OfflineFiles.LICENSE_KEY, "some-other-machine", NOW))
        .isInstanceOf(TamgaCheckoutException.FingerprintMismatchException.class)
        .satisfies(e -> {
          assertThat(((TamgaCheckoutException) e).errorCode()).isEqualTo("FINGERPRINT_MISMATCH");
          assertThat(e.getMessage()).doesNotContain("some-other-machine")
              .doesNotContain(OfflineFiles.FINGERPRINT);
        });
  }

  @Test
  void requireEncryptedRejectsPlainMachineFileAndAcceptsAnEncryptedOne() {
    MachineVerifyOptions strict = MachineVerifyOptions.builder().requireEncrypted(true)
        .nowUnixSeconds(NOW).build();

    assertThatThrownBy(() -> MachineFile.parse(machine(OfflineFiles.machineAttributes(), false))
        .verifyWithClaims(keys, OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, strict))
        .isInstanceOf(TamgaCheckoutException.EncryptionRequiredException.class);
    assertThatCode(() -> MachineFile.parse(machine(OfflineFiles.machineAttributes(), true))
        .verifyWithClaims(keys, OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, strict))
        .doesNotThrowAnyException();
  }

  @Test
  void requireExpiryRejectsMachineFileWithoutExp() {
    String pem = OfflineFiles.machinePem(signer, OfflineFiles.machineAttributes(),
        OfflineFiles.ISSUED_AT, null, false);

    assertThatThrownBy(() -> MachineFile.parse(pem).verifyWithClaims(keys,
        OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT,
        MachineVerifyOptions.builder().requireExpiry(true).nowUnixSeconds(NOW).build()))
        .isInstanceOf(TamgaCheckoutException.ExpiryRequiredException.class);
  }

  @Test
  void machineFileIssuedInTheFutureIsRefused() {
    assertThatThrownBy(() -> MachineFile.parse(machine(OfflineFiles.machineAttributes(), false))
        .verifyWithClaims(keys, OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT,
            OfflineFiles.ISSUED_AT - 61))
        .isInstanceOf(TamgaCheckoutException.FileNotYetValidException.class);
  }

  @Test
  void expectedLicenseAndPolicyAreCheckedAndAnAbsentFieldFailsTheCheck() {
    String pem = machine(OfflineFiles.machineAttributes(), false);
    MachineFile file = MachineFile.parse(pem);

    assertThatThrownBy(() -> file.verifyWithClaims(keys, OfflineFiles.LICENSE_KEY,
        OfflineFiles.FINGERPRINT, MachineVerifyOptions.builder()
            .expectedLicenseId("another-license").nowUnixSeconds(NOW).build()))
        .isInstanceOf(TamgaCheckoutException.LicenseMismatchException.class);
    assertThatThrownBy(() -> file.verifyWithClaims(keys, OfflineFiles.LICENSE_KEY,
        OfflineFiles.FINGERPRINT, MachineVerifyOptions.builder()
            .expectedPolicyIds(Collections.singleton("another-policy")).nowUnixSeconds(NOW)
            .build()))
        .isInstanceOf(TamgaCheckoutException.PolicyMismatchException.class);

    Map<String, Object> bare = OfflineFiles.machineAttributes();
    bare.remove("license_id");
    bare.remove("policy_id");
    assertThatThrownBy(() -> MachineFile.parse(machine(bare, false)).verifyWithClaims(keys,
        OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, MachineVerifyOptions.builder()
            .expectedLicenseId(OfflineFiles.LICENSE_ID).nowUnixSeconds(NOW).build()))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessageContaining("license_id");
    assertThatThrownBy(() -> MachineFile.parse(machine(bare, false)).verifyWithClaims(keys,
        OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, MachineVerifyOptions.builder()
            .expectedPolicyIds(Collections.singleton(OfflineFiles.POLICY_ID))
            .nowUnixSeconds(NOW).build()))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessageContaining("policy_id");
    // With no expectations a stand-alone verify may leave them absent (TODO-MACH-IDS).
    assertThatCode(() -> MachineFile.parse(machine(bare, false)).verifyWithClaims(keys,
        OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, NOW)).doesNotThrowAnyException();
  }

  @Test
  void anEncryptedMachineFileWithNullFingerprintIsCheckoutErrorNotNullPointer() {
    String pem = machine(OfflineFiles.machineAttributes(), true);

    assertThatThrownBy(() -> MachineFile.parse(pem)
        .verifyWithClaims(keys, OfflineFiles.LICENSE_KEY, null, NOW))
        .isInstanceOf(TamgaCheckoutException.class);
  }

  // ---------------------------------------------------------------- the pair helper

  @Test
  void theMatchingPairVerifiesAndAppliesTheLicenseOptions() {
    VerifiedLicenseAndMachine pair = OfflineCheckout.verifyLicenseAndMachine(license(true),
        machine(OfflineFiles.machineAttributes(), true), OfflineFiles.LICENSE_KEY,
        OfflineFiles.FINGERPRINT, keys,
        licenseOptions().toBuilder().expectedProductId(OfflineFiles.PRODUCT_ID)
            .requireEncrypted(true).requireExpiry(true).build());

    assertThat(pair.license().license().productId()).isEqualTo(OfflineFiles.PRODUCT_ID);
    assertThat(pair.machine().machine().fingerprint()).isEqualTo(OfflineFiles.FINGERPRINT);
  }

  @Test
  void machineFileOfAnotherLicenseIsRefused() {
    Map<String, Object> attrs = OfflineFiles.machineAttributes();
    attrs.put("license_id", "01936f3e-0000-7000-8000-0000000fffff");

    assertThatThrownBy(() -> OfflineCheckout.verifyLicenseAndMachine(license(false),
        machine(attrs, false), OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, keys,
        licenseOptions()))
        .isInstanceOf(TamgaCheckoutException.LicenseMismatchException.class)
        .satisfies(e -> assertThat(((TamgaCheckoutException) e).errorCode())
            .isEqualTo("LICENSE_MISMATCH"));
  }

  @Test
  void machineFileOfAnotherPolicyIsRefused() {
    Map<String, Object> attrs = OfflineFiles.machineAttributes();
    attrs.put("policy_id", OfflineFiles.OTHER_POLICY_ID);

    assertThatThrownBy(() -> OfflineCheckout.verifyLicenseAndMachine(license(false),
        machine(attrs, false), OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, keys,
        licenseOptions()))
        .isInstanceOf(TamgaCheckoutException.PolicyMismatchException.class);
  }

  @Test
  void machineFileForAnotherMachineIsRefused() {
    assertThatThrownBy(() -> OfflineCheckout.verifyLicenseAndMachine(license(false),
        machine(OfflineFiles.machineAttributes(), false), OfflineFiles.LICENSE_KEY,
        "not-this-machine", keys, licenseOptions()))
        .isInstanceOf(TamgaCheckoutException.FingerprintMismatchException.class);
  }

  @Test
  void requireEncryptedAppliesToBothFiles() {
    LicenseVerifyOptions strict = licenseOptions().toBuilder().requireEncrypted(true).build();

    assertThatThrownBy(() -> OfflineCheckout.verifyLicenseAndMachine(license(true),
        machine(OfflineFiles.machineAttributes(), false), OfflineFiles.LICENSE_KEY,
        OfflineFiles.FINGERPRINT, keys, strict))
        .isInstanceOf(TamgaCheckoutException.EncryptionRequiredException.class);
  }

  @Test
  void machineFileThatDoesNotNameItsLicenseOrPolicyCannotBePaired() {
    Map<String, Object> attrs = OfflineFiles.machineAttributes();
    attrs.remove("license_id");

    assertThatThrownBy(() -> OfflineCheckout.verifyLicenseAndMachine(license(false),
        machine(attrs, false), OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, keys,
        licenseOptions()))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void machineFileThatDoesNotNameItsPolicyCannotBePaired() {
    Map<String, Object> attrs = OfflineFiles.machineAttributes();
    attrs.remove("policy_id");

    assertThatThrownBy(() -> OfflineCheckout.verifyLicenseAndMachine(license(false),
        machine(attrs, false), OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, keys,
        licenseOptions()))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessageContaining("policy_id");
  }

  @Test
  void thePairHelperRequiresFingerprintAndAcceptsDefaultOptions() {
    assertThatThrownBy(() -> OfflineCheckout.verifyLicenseAndMachine(
        OfflineFiles.licensePem(signer, OfflineFiles.licenseAttributes(), OfflineFiles.ISSUED_AT,
            null, false),
        machine(OfflineFiles.machineAttributes(), false), OfflineFiles.LICENSE_KEY, null, keys,
        null)).isInstanceOf(TamgaCheckoutException.class);
  }

  @Test
  void pairHelperAcceptsTheDefaultOptionsOverload() {
    VerifiedLicenseAndMachine pair = OfflineCheckout.verifyLicenseAndMachine(
        OfflineFiles.licensePem(signer, OfflineFiles.licenseAttributes(), OfflineFiles.ISSUED_AT,
            null, false),
        OfflineFiles.machinePem(signer, OfflineFiles.machineAttributes(), OfflineFiles.ISSUED_AT,
            null, false),
        OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, keys);

    assertThat(pair.machine().machine().groupId()).isNull();
    assertThat(pair.machine().machine().environmentId()).isNull();
  }

  @Test
  void machineExposesGroupAndEnvironmentIds() {
    Map<String, Object> attrs = OfflineFiles.machineAttributes();
    attrs.put("group_id", "g-1");
    attrs.put("environment_id", "e-1");

    VerifiedMachineFile verified = MachineFile.parse(machine(attrs, false))
        .verifyWithClaims(keys, OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, NOW);

    assertThat(verified.machine().groupId()).isEqualTo("g-1");
    assertThat(verified.machine().environmentId()).isEqualTo("e-1");
  }
}
