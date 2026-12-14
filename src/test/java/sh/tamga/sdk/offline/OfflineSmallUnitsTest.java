package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;
import java.util.Collections;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.model.SigningKey;
import sh.tamga.sdk.testing.TestSigningKey;

/** Small contracts the larger flows only touch in passing. */
class OfflineSmallUnitsTest {

  private static final String ACCOUNT = "01936f3e-0000-7000-8000-00000000a001";
  private static final String PRODUCT = "01936f3e-0000-7000-8000-00000000d001";
  private static final String NONCE = "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA";

  private static void refused(RequestEncoder.Inputs inputs) {
    assertThatThrownBy(() -> RequestEncoder.encode(inputs, null))
        .isInstanceOf(OfflineException.class)
        .extracting(e -> ((OfflineException) e).code())
        .isEqualTo(OfflineException.Code.INVALID_REQUEST);
  }

  private static RequestEncoder.Inputs request(String license, String machine, String fingerprint,
      String scheme, String source) {
    return new RequestEncoder.Inputs(RequestKind.ACTIVATE, ACCOUNT, PRODUCT, license, machine,
        fingerprint, scheme, source, null, NONCE, 1L, "tamga-java/test");
  }

  @Test
  void requestInputsThatAreNotWellFormedAreRefused() {
    refused(request("not-a-uuid", null, "fp", "custom", null));
    refused(request(null, "01936f3e-0000-7000-8000-00000000e001", "fp", "custom", null));
    refused(request(null, null, null, "custom", null));
    refused(request(null, null, "", "custom", null));
    refused(request(null, null, "a" + (char) 0 + "b", "custom", null));
    refused(request(null, null, "fp", "", null));
    refused(request(null, null, "fp", "custom", ""));
    refused(request(null, null, new String(new char[301]).replace('\0', 'x'), "custom", null));
    assertThat(RequestEncoder.encode(request(null, null, "fp", "custom", "src"), null).text())
        .startsWith("tor1.");
  }

  @Test
  void pageBaseUrlWithTrailingSlashesIsTrimmed() {
    OfflineRequest request = RequestEncoder.encode(request(null, null, "fp", "custom", null),
        "https://console.example.com///");

    assertThat(request.url()).startsWith("https://console.example.com/").doesNotContain("///");
  }

  @Test
  void idsNormaliseToLowerCaseOrNothing() {
    assertThat(Ids.normalize("01936F3E-0000-7000-8000-00000000A001"))
        .isEqualTo("01936f3e-0000-7000-8000-00000000a001");
    assertThat(Ids.normalize(null)).isNull();
    assertThat(Ids.normalize("nope")).isNull();
    assertThat(Ids.isCanonical("01936F3E-0000-7000-8000-00000000A001")).isFalse();
    assertThat(Ids.isCanonical(null)).isFalse();
  }

  @Test
  void theSdkIdNamesTheJavaSdk() {
    assertThat(SdkId.value()).startsWith("tamga-java/");
  }

  @Test
  void signingKeySetWithNoRetiredKeysBehavesLikeTheActiveOnlyOne() {
    String key = TestSigningKey.generate().publicKeyBase64();

    SigningKeySet set = SigningKeySet.ofPublicKeys(Collections.singletonList(key), null);

    assertThat(set.size()).isEqualTo(1);
    assertThatThrownBy(() -> SigningKeySet.ofPublicKeys(Collections.singletonList(key),
        Arrays.asList("not base64!")))
        .isInstanceOf(RuntimeException.class);
  }

  @Test
  void signingKeysCompareByEveryMember() {
    String key = TestSigningKey.generate().publicKeyBase64();
    SigningKey retired = SigningKey.retiredMlDsa87("kid", key);

    assertThat(retired).isEqualTo(SigningKey.retiredMlDsa87("kid", key))
        .hasSameHashCodeAs(SigningKey.retiredMlDsa87("kid", key))
        .isNotEqualTo(SigningKey.retiredMlDsa87("other", key))
        .isNotEqualTo(SigningKey.mlDsa87("kid", key))
        .isNotEqualTo(SigningKey.retiredMlDsa87("kid", TestSigningKey.generate()
            .publicKeyBase64()))
        .isNotEqualTo("kid").isNotEqualTo(null);
  }

  @Test
  void sdkIdNamesTheVersionOrDev() {
    assertThat(SdkId.forVersion(null)).isEqualTo("tamga-java/dev");
    assertThat(SdkId.forVersion("1.2.3")).isEqualTo("tamga-java/1.2.3");
  }

  @Test
  void machineAndFingerprintFaultsAreRefused() {
    refused(request(null, "not-a-uuid", "fp", "custom", null));
    refused(request(null, null, "lone" + (char) 0xd800 + "surrogate", "custom", null));
    assertThat(RequestEncoder.encode(request(null, null, "fp", "custom", null), "///").url())
        .isNotNull();
  }

  @Test
  void androidIsRecognisedByVendorOrRuntime() {
    assertThat(FileStateBackend.isAndroid("The Android Project", "x")).isTrue();
    assertThat(FileStateBackend.isAndroid("Oracle", "Android Runtime")).isTrue();
    assertThat(FileStateBackend.isAndroid("Oracle", "OpenJDK")).isFalse();
  }

  @Test
  void onlyWindowsTreatsSharingViolationAsTransient() {
    java.io.IOException denied = new java.nio.file.AccessDeniedException("x");
    java.io.IOException sharing = new java.nio.file.FileSystemException("x", null,
        "The process cannot access the file because it is being used by another process");

    assertThat(FileStateBackend.isTransientRenameFailure("Windows 11", denied)).isTrue();
    assertThat(FileStateBackend.isTransientRenameFailure("Windows 11", sharing)).isTrue();
    assertThat(FileStateBackend.isTransientRenameFailure("Windows 11",
        new java.nio.file.FileSystemException("x", null, "No space left"))).isFalse();
    assertThat(FileStateBackend.isTransientRenameFailure("Windows 11",
        new java.io.IOException("x"))).isFalse();
    assertThat(FileStateBackend.isTransientRenameFailure("Linux", denied)).isFalse();
  }

  @Test
  void fingerprintIsRequiredByTheConfiguration() {
    OfflineConfig.Builder builder = OfflineConfig.builder().accountId(ACCOUNT).productId(PRODUCT)
        .licenseKey(Fixture.KEY).trustedKeys(sh.tamga.sdk.testing.TestKeySets.active(
            TestSigningKey.generate())).state(new MemoryStateBackend());

    assertThatThrownBy(builder::build).isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("fingerprint");
  }
}
