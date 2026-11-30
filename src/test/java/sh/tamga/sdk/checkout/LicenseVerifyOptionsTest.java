package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.License;
import sh.tamga.sdk.support.OfflineFiles;

/** What an application can require of a {@code .lic} file, one option at a time. */
class LicenseVerifyOptionsTest {

  private static final long NOW = OfflineFiles.ISSUED_AT + 3600L;

  private final Ed25519PrivateKeyParameters signer = OfflineFiles.newSigningKey();
  private final SigningKeySet keys = OfflineFiles.keySetOf(signer);

  private LicenseVerifyOptions.Builder options() {
    return LicenseVerifyOptions.builder().nowUnixSeconds(NOW);
  }

  private VerifiedLicenseFile verify(String pem, LicenseVerifyOptions options) {
    return LicenseFile.parse(pem).verifyWithClaims(keys, OfflineFiles.LICENSE_KEY, options);
  }

  private String plain(Map<String, Object> attrs, Long exp) {
    return OfflineFiles.licensePem(signer, attrs, OfflineFiles.ISSUED_AT, exp, false);
  }

  // ---------------------------------------------------------------- B1: lossless model

  @Test
  void verifiedFileExposesEveryServerSignedIdAndLimit() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("owner_id", "owner-1");
    attrs.put("group_id", "group-1");
    attrs.put("environment_id", "env-1");
    attrs.put("max_cores", 8);
    attrs.put("max_memory", 16384);
    attrs.put("max_disk", 512000);
    attrs.put("max_processes", 4);
    attrs.put("entitlements", Arrays.asList("API", "EXPORT"));

    VerifiedLicenseFile verified = verify(plain(attrs, null), options().build());

    License license = verified.license();
    assertThat(license.productId()).isEqualTo(OfflineFiles.PRODUCT_ID);
    assertThat(license.policyId()).isEqualTo(OfflineFiles.POLICY_ID);
    assertThat(license.ownerId()).isEqualTo("owner-1");
    assertThat(license.groupId()).isEqualTo("group-1");
    assertThat(license.environmentId()).isEqualTo("env-1");
    assertThat(license.maxCores()).isEqualTo(8);
    assertThat(license.maxMemory()).isEqualTo(16384L);
    assertThat(license.maxDisk()).isEqualTo(512000L);
    assertThat(license.maxProcesses()).isEqualTo(4);
    assertThat(license.entitlements()).containsExactly("API", "EXPORT");
  }

  @Test
  void theRawVerifiedPayloadRoundTripsIncludingFieldTheSdkDoesNotModel() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("a_field_from_the_future", "kept");

    JsonNode raw = verify(plain(attrs, null), options().build()).raw();

    assertThat(raw.path("data").path("attributes").path("a_field_from_the_future").asText())
        .isEqualTo("kept");
    assertThat(raw.path("meta").path("iat").asLong()).isEqualTo(OfflineFiles.ISSUED_AT);
  }

  @Test
  void fileWithoutTheAlwaysSignedProductIdIsPayloadError() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.remove("product_id");

    assertThatThrownBy(() -> verify(plain(attrs, null), options().build()))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessageContaining("product_id");
  }

  @Test
  void signedExpiryThatCannotBeReadIsAnErrorNotAnAbsentExpiry() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("expiry", "not-a-date");

    assertThatThrownBy(() -> verify(plain(attrs, null), options().build()))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void entitlementsAreNullWhenTheFileDoesNotCarryThem() {
    License license = verify(plain(OfflineFiles.licenseAttributes(), null),
        options().build()).license();

    assertThat(license.entitlements()).isNull();
  }

  // ---------------------------------------------------------------- product / policy

  @Test
  void expectedProductIdAcceptsTheMatchingProduct() {
    assertThatCode(() -> verify(plain(OfflineFiles.licenseAttributes(), null),
        options().expectedProductId(OfflineFiles.PRODUCT_ID).build()))
        .doesNotThrowAnyException();
  }

  @Test
  void expectedProductIdRejectsAnotherProductsFileThatVerifiesUnderTheSameKeys() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("product_id", OfflineFiles.OTHER_PRODUCT_ID);

    assertThatThrownBy(() -> verify(plain(attrs, null),
        options().expectedProductId(OfflineFiles.PRODUCT_ID).build()))
        .isInstanceOf(TamgaCheckoutException.ProductMismatchException.class)
        .satisfies(e -> assertThat(((TamgaCheckoutException) e).errorCode())
            .isEqualTo("PRODUCT_MISMATCH"));
  }

  @Test
  void expectedPolicyIdsAcceptsMemberAndRejectsAnythingElse() {
    List<String> allowed = Collections.singletonList(OfflineFiles.POLICY_ID);
    assertThatCode(() -> verify(plain(OfflineFiles.licenseAttributes(), null),
        options().expectedPolicyIds(allowed).build())).doesNotThrowAnyException();

    Map<String, Object> other = OfflineFiles.licenseAttributes();
    other.put("policy_id", OfflineFiles.OTHER_POLICY_ID);
    assertThatThrownBy(() -> verify(plain(other, null),
        options().expectedPolicyIds(allowed).build()))
        .isInstanceOf(TamgaCheckoutException.PolicyMismatchException.class);
  }

  // ---------------------------------------------------------------- encryption / expiry options

  @Test
  void requireEncryptedRejectsPlainFileBeforeDecodingAnything() {
    assertThatThrownBy(() -> verify(plain(OfflineFiles.licenseAttributes(), null),
        options().requireEncrypted(true).build()))
        .isInstanceOf(TamgaCheckoutException.EncryptionRequiredException.class);
  }

  @Test
  void requireEncryptedAcceptsAnEncryptedFile() {
    String pem = OfflineFiles.licensePem(signer, OfflineFiles.licenseAttributes(),
        OfflineFiles.ISSUED_AT, null, true);

    assertThatCode(() -> verify(pem, options().requireEncrypted(true).build()))
        .doesNotThrowAnyException();
  }

  @Test
  void requireEncryptedStillReportsBadSignatureAsSignatureFailure() {
    // Signature first: the encryption requirement must not hint at a file nobody vouched for.
    Ed25519PrivateKeyParameters stranger = OfflineFiles.newSigningKey();
    String pem = OfflineFiles.licensePem(stranger, OfflineFiles.licenseAttributes(),
        OfflineFiles.ISSUED_AT, null, false);

    assertThatThrownBy(() -> verify(pem, options().requireEncrypted(true).build()))
        .isInstanceOf(TamgaCheckoutException.UnknownSigningKeyException.class)
        .isNotInstanceOf(TamgaCheckoutException.EncryptionRequiredException.class);
  }

  @Test
  void requireExpiryRejectsFileWithoutExpAndAcceptsOneWithIt() {
    assertThatThrownBy(() -> verify(plain(OfflineFiles.licenseAttributes(), null),
        options().requireExpiry(true).build()))
        .isInstanceOf(TamgaCheckoutException.ExpiryRequiredException.class);
    assertThatCode(() -> verify(plain(OfflineFiles.licenseAttributes(), NOW + 100),
        options().requireExpiry(true).build())).doesNotThrowAnyException();
  }

  // ---------------------------------------------------------------- always-on key and clock checks

  @Test
  void plainFileWithTheWrongLicenseKeyIsRejectedAndTheMessageNamesNeitherKey() {
    String pem = plain(OfflineFiles.licenseAttributes(), null);

    assertThatThrownBy(() -> LicenseFile.parse(pem)
        .verifyWithClaims(keys, "SOME-OTHER-KEY", options().build()))
        .isInstanceOf(TamgaCheckoutException.LicenseKeyMismatchException.class)
        .satisfies(e -> {
          assertThat(((TamgaCheckoutException) e).errorCode()).isEqualTo("LICENSE_KEY_MISMATCH");
          assertThat(e.getMessage()).doesNotContain("SOME-OTHER-KEY")
              .doesNotContain(OfflineFiles.LICENSE_KEY);
        });
  }

  @Test
  void plainFileWhoseKeyIsNullSkipsTheComparison() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("key", null);

    assertThatCode(() -> LicenseFile.parse(plain(attrs, null))
        .verifyWithClaims(keys, "ANY-KEY", options().build())).doesNotThrowAnyException();
  }

  @Test
  void anIatInTheFutureIsRefusedAsWoundBackClock() {
    String pem = plain(OfflineFiles.licenseAttributes(), null);

    assertThatThrownBy(() -> verify(pem, LicenseVerifyOptions.builder()
        .nowUnixSeconds(OfflineFiles.ISSUED_AT - 61).build()))
        .isInstanceOf(TamgaCheckoutException.FileNotYetValidException.class);
    assertThatCode(() -> verify(pem, LicenseVerifyOptions.builder()
        .nowUnixSeconds(OfflineFiles.ISSUED_AT - 60).build())).doesNotThrowAnyException();
  }

  @Test
  void anExpiredFileCarriesTheVerifiedLicenseForGracePeriodHandling() {
    String pem = plain(OfflineFiles.licenseAttributes(), NOW - 1000);

    assertThatThrownBy(() -> verify(pem, options().build()))
        .isInstanceOf(TamgaCheckoutException.LicenseFileExpiredException.class)
        .satisfies(e -> {
          TamgaCheckoutException.LicenseFileExpiredException expired =
              (TamgaCheckoutException.LicenseFileExpiredException) e;
          assertThat(expired.license().productId()).isEqualTo(OfflineFiles.PRODUCT_ID);
          assertThat(expired.claims().expiresAt()).isEqualTo(NOW - 1000);
        });
  }

  // ---------------------------------------------------------------- license state

  @Test
  void suspendedLicenseIsRefusedByDefaultAndCarriesItsContents() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("suspended", true);

    assertThatThrownBy(() -> verify(plain(attrs, null), options().build()))
        .isInstanceOf(TamgaCheckoutException.LicenseSuspendedException.class)
        .satisfies(e -> {
          TamgaCheckoutException.LicenseStateException state =
              (TamgaCheckoutException.LicenseStateException) e;
          assertThat(state.errorCode()).isEqualTo("LICENSE_SUSPENDED");
          assertThat(state.license().suspended()).isTrue();
          assertThat(state.license().policyId()).isEqualTo(OfflineFiles.POLICY_ID);
          assertThat(state.claims().id()).isEqualTo("test-jti");
        });
  }

  @Test
  void anExpiredLicenseIsRefusedByDefaultOnceTheSkewAllowanceIsSpent() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("expiry", "2026-01-01T00:30:00Z");
    long expiry = OfflineFiles.ISSUED_AT + 1800;
    String pem = plain(attrs, null);

    assertThatCode(() -> verify(pem, LicenseVerifyOptions.builder()
        .nowUnixSeconds(expiry + 60).build())).doesNotThrowAnyException();
    assertThatThrownBy(() -> verify(pem, LicenseVerifyOptions.builder()
        .nowUnixSeconds(expiry + 61).build()))
        .isInstanceOf(TamgaCheckoutException.LicenseExpiredException.class)
        .satisfies(e -> {
          TamgaCheckoutException.LicenseStateException state =
              (TamgaCheckoutException.LicenseStateException) e;
          assertThat(state.errorCode()).isEqualTo("LICENSE_EXPIRED");
          assertThat(state.license().expiry()).isNotNull();
        });
  }

  @Test
  void enforceLicenseStateCanBeSwitchedOffForGraceAwareCaller() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("suspended", true);

    assertThatCode(() -> verify(plain(attrs, null),
        options().enforceLicenseState(false).build())).doesNotThrowAnyException();
  }

  @Test
  void theOldOverloadsEnforceLicenseStateToo() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("suspended", true);
    LicenseFile file = LicenseFile.parse(plain(attrs, null));

    assertThatThrownBy(() -> file.verifyWithClaims(keys, OfflineFiles.LICENSE_KEY, NOW))
        .isInstanceOf(TamgaCheckoutException.LicenseSuspendedException.class);
  }

  // ---------------------------------------------------------------- entitlements

  @Test
  void requiredEntitlementsPassWhenAllArePresent() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("entitlements", Arrays.asList("API", "EXPORT"));

    assertThatCode(() -> verify(plain(attrs, null),
        options().requiredEntitlements(Arrays.asList("EXPORT", "API")).build()))
        .doesNotThrowAnyException();
  }

  @Test
  void missingRequiredEntitlementIsNamed() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("entitlements", Collections.singletonList("API"));

    assertThatThrownBy(() -> verify(plain(attrs, null),
        options().requiredEntitlements(Arrays.asList("API", "SSO")).build()))
        .isInstanceOf(TamgaCheckoutException.EntitlementsMissingException.class)
        .satisfies(e -> assertThat(
            ((TamgaCheckoutException.EntitlementsMissingException) e).missing())
            .containsExactly("SSO"));
  }

  @Test
  void requiredEntitlementsFailClosedWhenTheFileCarriesNoList() {
    assertThatThrownBy(() -> verify(plain(OfflineFiles.licenseAttributes(), null),
        options().requiredEntitlements(Collections.singletonList("API")).build()))
        .isInstanceOf(TamgaCheckoutException.EntitlementsUnavailableException.class)
        .satisfies(e -> assertThat(((TamgaCheckoutException) e).errorCode())
            .isEqualTo("ENTITLEMENTS_UNAVAILABLE"));
  }

  // ---------------------------------------------------------------- JAVA-10 robustness

  @Test
  void anEncryptedFileWithNullLicenseKeyIsCheckoutErrorNotNullPointer() {
    String pem = OfflineFiles.licensePem(signer, OfflineFiles.licenseAttributes(),
        OfflineFiles.ISSUED_AT, null, true);

    assertThatThrownBy(() -> LicenseFile.parse(pem).verifyWithClaims(keys, null, options().build()))
        .isInstanceOf(TamgaCheckoutException.class);
  }

  // ---------------------------------------------------------------- check order (B3)

  @Test
  void expiredFileOfAnotherProductIsProductMismatchNotAnExpiry() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("product_id", OfflineFiles.OTHER_PRODUCT_ID);
    String pem = plain(attrs, NOW - 1000);

    assertThatThrownBy(() -> verify(pem,
        options().expectedProductId(OfflineFiles.PRODUCT_ID).build()))
        .isInstanceOf(TamgaCheckoutException.ProductMismatchException.class)
        .isNotInstanceOf(TamgaCheckoutException.LicenseFileExpiredException.class);
  }

  @Test
  void suspendedFileOfAnotherProductIsProductMismatchNotSuspension() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("product_id", OfflineFiles.OTHER_PRODUCT_ID);
    attrs.put("suspended", true);

    assertThatThrownBy(() -> verify(plain(attrs, null),
        options().expectedProductId(OfflineFiles.PRODUCT_ID).build()))
        .isInstanceOf(TamgaCheckoutException.ProductMismatchException.class);
  }

  @Test
  void expiredAndSuspendedFilesOfAnotherPolicyArePolicyMismatches() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("policy_id", OfflineFiles.OTHER_POLICY_ID);
    attrs.put("suspended", true);
    List<String> allowed = Collections.singletonList(OfflineFiles.POLICY_ID);

    assertThatThrownBy(() -> verify(plain(attrs, NOW - 1000),
        options().expectedPolicyIds(allowed).build()))
        .isInstanceOf(TamgaCheckoutException.PolicyMismatchException.class);
  }

  @Test
  void iatInTheFutureOfAnotherProductIsStillProductMismatch() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("product_id", OfflineFiles.OTHER_PRODUCT_ID);

    assertThatThrownBy(() -> verify(plain(attrs, null), LicenseVerifyOptions.builder()
        .expectedProductId(OfflineFiles.PRODUCT_ID)
        .nowUnixSeconds(OfflineFiles.ISSUED_AT - 3600).build()))
        .isInstanceOf(TamgaCheckoutException.ProductMismatchException.class);
  }

  // ---------------------------------------------------------------- entitlements are exact

  @Test
  void requiredEntitlementsAreCaseSensitive() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("entitlements", Collections.singletonList("pro"));

    assertThatThrownBy(() -> verify(plain(attrs, null),
        options().requiredEntitlements(Collections.singletonList("Pro")).build()))
        .isInstanceOf(TamgaCheckoutException.EntitlementsMissingException.class)
        .satisfies(e -> assertThat(
            ((TamgaCheckoutException.EntitlementsMissingException) e).missing())
            .containsExactly("Pro"));
  }

  // ---------------------------------------------------------------- option plumbing

  @Test
  void builderRoundTripsAndClockIsUsedForEveryTimeCheck() {
    LicenseVerifyOptions base = LicenseVerifyOptions.builder()
        .expectedProductId(OfflineFiles.PRODUCT_ID)
        .expectedPolicyIds(Collections.singletonList(OfflineFiles.POLICY_ID))
        .requiredEntitlements(Collections.singletonList("API")).requireEncrypted(true)
        .requireExpiry(true).enforceLicenseState(false).clock(() -> NOW).build();

    LicenseVerifyOptions copy = base.toBuilder().build();

    assertThat(copy.expectedProductId()).isEqualTo(OfflineFiles.PRODUCT_ID);
    assertThat(copy.expectedPolicyIds()).containsExactly(OfflineFiles.POLICY_ID);
    assertThat(copy.requiredEntitlements()).containsExactly("API");
    assertThat(copy.requireEncrypted()).isTrue();
    assertThat(copy.requireExpiry()).isTrue();
    assertThat(copy.enforceLicenseState()).isFalse();
    assertThat(LicenseVerifyOptions.defaults().expectedPolicyIds()).isNull();
    assertThat(LicenseVerifyOptions.defaults().requiredEntitlements()).isNull();
    assertThatThrownBy(() -> LicenseVerifyOptions.builder().clock(null))
        .isInstanceOf(NullPointerException.class);
  }

  @Test
  void machineOptionsExposeTheirSettings() {
    MachineVerifyOptions options = MachineVerifyOptions.builder().requireEncrypted(true)
        .requireExpiry(true).expectedLicenseId("l")
        .expectedPolicyIds(Collections.singletonList("p")).clock(() -> NOW).build();

    assertThat(options.requireEncrypted()).isTrue();
    assertThat(options.requireExpiry()).isTrue();
    assertThat(options.expectedLicenseId()).isEqualTo("l");
    assertThat(options.expectedPolicyIds()).containsExactly("p");
    assertThat(MachineVerifyOptions.defaults().expectedPolicyIds()).isNull();
    assertThatThrownBy(() -> MachineVerifyOptions.builder().clock(null))
        .isInstanceOf(NullPointerException.class);
  }

  @Test
  void verifyAndDecryptTakesOptionsAndReturnsTheVerifiedFile() {
    VerifiedLicenseFile verified = LicenseFile.parse(plain(OfflineFiles.licenseAttributes(), null))
        .verifyAndDecrypt(keys, OfflineFiles.LICENSE_KEY, options().build());

    assertThat(verified.license().productId()).isEqualTo(OfflineFiles.PRODUCT_ID);
    assertThat(verified.claims().id()).isEqualTo("test-jti");
  }

  @Test
  void fileWithoutDataObjectOrWithNonBooleanSuspendedFlagIsPayloadError() {
    Map<String, Object> attrs = OfflineFiles.licenseAttributes();
    attrs.put("suspended", "yes");

    assertThatThrownBy(() -> verify(plain(attrs, null), options().build()))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessageContaining("suspended");
    String noData = OfflineFiles.plainPemOf("{\"meta\":{\"iat\":1}}", signer);
    assertThatThrownBy(() -> verify(noData, options().build()))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessageContaining("data");
  }

  @Test
  void errorsExposeWhatTheyWereRaisedWith() {
    TamgaCheckoutException.ProductMismatchException mismatch =
        new TamgaCheckoutException.ProductMismatchException("expected", "actual");

    assertThat(mismatch.expectedProductId()).isEqualTo("expected");
  }
}
