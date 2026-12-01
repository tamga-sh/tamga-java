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

    Map<String, Object> noLicense = withoutId("license_id");
    Map<String, Object> noPolicy = withoutId("policy_id");
    assertThatThrownBy(() -> MachineFile.parse(machine(noLicense, false)).verifyWithClaims(keys,
        OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, MachineVerifyOptions.builder()
            .expectedLicenseId(OfflineFiles.LICENSE_ID).nowUnixSeconds(NOW).build()))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessageContaining("license_id");
    assertThatThrownBy(() -> MachineFile.parse(machine(noPolicy, false)).verifyWithClaims(keys,
        OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, MachineVerifyOptions.builder()
            .expectedPolicyIds(Collections.singleton(OfflineFiles.POLICY_ID))
            .nowUnixSeconds(NOW).build()))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessageContaining("policy_id");
  }

  // ---------------------------------------------------------------- ids are required everywhere

  private static final String[] MISSING_ID_FIELDS = {"license_id", "policy_id"};

  private Map<String, Object> withoutId(String field) {
    Map<String, Object> attrs = OfflineFiles.machineAttributes();
    attrs.remove(field);
    return attrs;
  }

  @Test
  void everyStandAloneVerifyEntryPointRequiresTheLicenseAndPolicyIds() {
    for (String field : MISSING_ID_FIELDS) {
      for (boolean encrypted : new boolean[] {false, true}) {
        MachineFile file = MachineFile.parse(machine(withoutId(field), encrypted));
        final byte[] ed25519Key = signer.generatePublicKey().getEncoded();

        assertPayloadErrorNaming(field, () -> file.verifyAndDecrypt(keys, OfflineFiles.LICENSE_KEY,
            OfflineFiles.FINGERPRINT));
        assertPayloadErrorNaming(field, () -> file.verifyWithClaims(keys, OfflineFiles.LICENSE_KEY,
            OfflineFiles.FINGERPRINT, NOW));
        assertPayloadErrorNaming(field, () -> file.verifyWithClaims(keys, OfflineFiles.LICENSE_KEY,
            OfflineFiles.FINGERPRINT, MachineVerifyOptions.defaults()));
        assertPayloadErrorNaming(field, () -> file.verifyAndDecrypt(
            sh.tamga.sdk.model.LicenseScheme.ED25519_SIGN, ed25519Key, OfflineFiles.LICENSE_KEY,
            OfflineFiles.FINGERPRINT));
        assertPayloadErrorNaming(field, () -> file.verifyWithClaims(
            sh.tamga.sdk.model.LicenseScheme.ED25519_SIGN, ed25519Key, OfflineFiles.LICENSE_KEY,
            OfflineFiles.FINGERPRINT, NOW));
      }
    }
  }

  @Test
  void pairHelperRequiresTheLicenseAndPolicyIdsOnTheMachineFile() {
    for (String field : MISSING_ID_FIELDS) {
      assertPayloadErrorNaming(field, () -> OfflineCheckout.verifyLicenseAndMachine(license(false),
          machine(withoutId(field), false), OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT,
          keys, licenseOptions()));
    }
  }

  @Test
  void anIdThatIsNotTextIsPayloadErrorToo() {
    Map<String, Object> attrs = OfflineFiles.machineAttributes();
    attrs.put("license_id", 42);

    assertPayloadErrorNaming("license_id", () -> MachineFile.parse(machine(attrs, false))
        .verifyWithClaims(keys, OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, NOW));
  }

  @Test
  void fullyFormedMachineFileStillVerifiesStandAlone() {
    Map<String, Object> attrs = OfflineFiles.machineAttributes();
    attrs.put("owner_id", "owner-1");
    attrs.put("group_id", "group-1");
    attrs.put("environment_id", "env-1");

    VerifiedMachineFile verified = MachineFile.parse(machine(attrs, false))
        .verifyWithClaims(keys, OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, NOW);

    assertThat(verified.machine().licenseId()).isEqualTo(OfflineFiles.LICENSE_ID);
    assertThat(verified.machine().policyId()).isEqualTo(OfflineFiles.POLICY_ID);
  }

  /** A signed id absent from the payload must be an error naming it, never a pass. */
  private static void assertPayloadErrorNaming(String field, Runnable verify) {
    assertThatThrownBy(verify::run)
        .describedAs("missing %s", field)
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessageContaining(field);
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

  @Test
  void emptyIdIsPayloadErrorToo() {
    Map<String, Object> attrs = OfflineFiles.machineAttributes();
    attrs.put("policy_id", "");

    assertPayloadErrorNaming("policy_id", () -> MachineFile.parse(machine(attrs, false))
        .verifyWithClaims(keys, OfflineFiles.LICENSE_KEY, OfflineFiles.FINGERPRINT, NOW));
  }
}
