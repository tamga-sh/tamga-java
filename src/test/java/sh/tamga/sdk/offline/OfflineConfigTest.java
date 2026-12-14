package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.LicenseVerifyOptions;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.fingerprint.FingerprintMetadata;
import sh.tamga.sdk.testing.TestKeySets;
import sh.tamga.sdk.testing.TestSigningKey;

class OfflineConfigTest {

  private static final String OTHER_ID = "01936f3e-0000-7000-8000-00000000d777";

  private static OfflineConfig.Builder valid() {
    return OfflineConfig.builder().accountId(Fixture.ACCOUNT).productId(Fixture.PRODUCT)
        .licenseKey(Fixture.KEY).fingerprint(Fixture.FINGERPRINT)
        .trustedKeys(TestKeySets.active(TestSigningKey.generate()))
        .state(new MemoryStateBackend());
  }

  private static void refused(OfflineConfig.Builder builder, String fragment) {
    assertThatThrownBy(builder::build).isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(fragment);
  }

  @Test
  void completeConfigurationBuildsWithDefaults() {
    OfflineConfig config = valid().build();

    assertThat(config.rollbackToleranceSeconds())
        .isEqualTo(OfflineConfig.DEFAULT_ROLLBACK_TOLERANCE_SECONDS);
    assertThat(config.fingerprintScheme()).isEqualTo(FingerprintMetadata.CUSTOM_SCHEME);
    assertThat(config.fingerprintSource()).isNull();
    assertThat(config.licenseId()).isNull();
    assertThat(config.pageBaseUrl()).isNull();
    assertThat(config.clock().getAsLong()).isGreaterThan(1_700_000_000L);
  }

  @Test
  void idsMustBeLowerCaseCanonicalUuids() {
    refused(valid().accountId(Fixture.ACCOUNT.toUpperCase(java.util.Locale.ROOT)), "accountId");
    refused(valid().accountId(null), "accountId");
    refused(valid().productId("not-a-uuid"), "productId");
    refused(valid().licenseId("{" + OTHER_ID + "}"), "licenseId");
    assertThat(valid().licenseId(OTHER_ID).build().licenseId()).isEqualTo(OTHER_ID);
  }

  @Test
  void requiredFieldsAreRequired() {
    refused(valid().licenseKey(""), "licenseKey");
    refused(valid().licenseKey(null), "licenseKey");
    refused(valid().fingerprint(""), "fingerprint");
    refused(valid().trustedKeys(null), "trustedKeys");
    refused(valid().trustedKeys(SigningKeySet.empty()), "trustedKeys");
    refused(valid().verifyOptions(null), "verifyOptions");
    refused(valid().clock(null), "clock");
  }

  @Test
  void theRollbackToleranceIsBoundedToMinuteAndAnHour() {
    refused(valid().rollbackToleranceSeconds(59), "rollbackToleranceSeconds");
    refused(valid().rollbackToleranceSeconds(3601), "rollbackToleranceSeconds");
    assertThat(valid().rollbackToleranceSeconds(60).build().rollbackToleranceSeconds())
        .isEqualTo(60);
    assertThat(valid().rollbackToleranceSeconds(3600).build().rollbackToleranceSeconds())
        .isEqualTo(3600);
  }

  @Test
  void verifyOptionsNamingAnotherProductAreConfigurationError() {
    refused(valid().verifyOptions(LicenseVerifyOptions.builder().expectedProductId(OTHER_ID)
        .build()), "different product");
    assertThat(valid().verifyOptions(LicenseVerifyOptions.builder()
        .expectedProductId(Fixture.PRODUCT).build()).build()).isNotNull();
  }

  @Test
  void pageBaseUrlMustBeAnHttpOriginWithoutQueryOrFragment() {
    refused(valid().pageBaseUrl("ftp://x"), "pageBaseUrl");
    refused(valid().pageBaseUrl("mailto:x@example.com"), "pageBaseUrl");
    assertThat(valid().pageBaseUrl("http://localhost:3000").build().pageBaseUrl())
        .isEqualTo("http://localhost:3000");
    refused(valid().pageBaseUrl("https://x/?a=1"), "pageBaseUrl");
    refused(valid().pageBaseUrl("https://x/#f"), "pageBaseUrl");
    refused(valid().pageBaseUrl("https://x y"), "pageBaseUrl");
    assertThat(valid().pageBaseUrl("HTTPS://console.example.com").build().pageBaseUrl())
        .isEqualTo("HTTPS://console.example.com");
  }

  @Test
  void missingStateBackendFallsBackToTheDefaultDirectoryOrIsRefused() {
    OfflineConfig.Builder builder = OfflineConfig.builder().accountId(Fixture.ACCOUNT)
        .productId(Fixture.PRODUCT).licenseKey(Fixture.KEY).fingerprint(Fixture.FINGERPRINT)
        .trustedKeys(TestKeySets.active(TestSigningKey.generate()));

    if (FileStateBackend.defaultDirectory(Fixture.ACCOUNT, Fixture.PRODUCT).isPresent()) {
      assertThat(builder.build().state()).isInstanceOf(FileStateBackend.class);
    } else {
      refused(builder, "state backend");
    }
  }

  @Test
  void theLicenseKeyAndFingerprintNeverShowInAnyStringForm() {
    Fixture fx = new Fixture();
    OfflineConfig config = valid().licenseKey("SECRET-LICENSE-KEY-123")
        .fingerprint("secret-fingerprint-456").build();
    OfflineActivator activator = new OfflineActivator(config);
    OfflineRequest request = activator.createRequest(RequestKind.ACTIVATE);

    for (String text : new String[] {config.toString(), activator.toString(),
        request.toString()}) {
      assertThat(text).doesNotContain("SECRET-LICENSE-KEY-123").doesNotContain("secret-finger")
          .doesNotContain(request.text());
    }
    assertThat(fx.activator.toString()).doesNotContain(Fixture.KEY);
  }

  @Test
  void noErrorMessageEverCarriesTheLicenseKeyOrBundle() {
    Fixture fx = new Fixture();
    fx.install();
    byte[] damaged = fx.state.snapshot();
    damaged[20] ^= 1;
    fx.state.set(damaged);

    assertThatThrownBy(() -> fx.activator.verifyInstalled()).isInstanceOf(OfflineException.class)
        .satisfies(e -> {
          assertThat(e.getMessage()).doesNotContain(Fixture.KEY).doesNotContain("BEGIN");
          assertThat(e.toString()).doesNotContain(Fixture.KEY);
        });
  }

  @Test
  void everyWireCodeHasFixedMessageAndTheOthersHaveNoWireName() {
    for (OfflineException.Code code : OfflineException.Code.values()) {
      if (code.errorCode() == null) {
        assertThatThrownBy(() -> java.util.Objects.requireNonNull(OfflineException.of(code)))
            .isInstanceOf(IllegalArgumentException.class);
        continue;
      }
      if (code == OfflineException.Code.BUNDLE_INVALID
          || code == OfflineException.Code.CLOCK_ROLLBACK
          || code == OfflineException.Code.CONFIG_INVALID
          || code == OfflineException.Code.REQUEST_TOO_LARGE) {
        continue;
      }
      OfflineException e = OfflineException.of(code);
      assertThat(e.code()).isEqualTo(code);
      assertThat(e.errorCode()).isEqualTo(code.errorCode());
      assertThat(e.getMessage()).contains(code.errorCode());
    }
    OfflineException rollback = OfflineException.clockRollback(10, 20);
    assertThat(rollback.errorCode()).isEqualTo("CLOCK_ROLLBACK");
    // The two local request-build names are SDK-only; the server's OFFLINE_REQUEST_INVALID is
    // never reported for a local failure (A47).
    OfflineException invalid = OfflineException.invalidRequest("x");
    assertThat(invalid.code()).isEqualTo(OfflineException.Code.CONFIG_INVALID);
    assertThat(invalid.errorCode()).isEqualTo("OFFLINE_CONFIG_INVALID");
    OfflineException large = OfflineException.requestTooLarge(1536);
    assertThat(large.code()).isEqualTo(OfflineException.Code.REQUEST_TOO_LARGE);
    assertThat(large.errorCode()).isEqualTo("OFFLINE_REQUEST_TOO_LARGE");
    for (OfflineException.Code code : OfflineException.Code.values()) {
      assertThat(code.errorCode()).isNotEqualTo("OFFLINE_REQUEST_INVALID");
    }
  }

  @Test
  void machineInfoIsImmutableAndEchoesWhatWasSet() {
    MachineInfo info = MachineInfo.builder().name("n").hostname("h").platform("p").cores(2)
        .memory(3L).disk(4L).build();

    assertThat(info.name()).isEqualTo("n");
    assertThat(info.hostname()).isEqualTo("h");
    assertThat(info.platform()).isEqualTo("p");
    assertThat(info.cores()).isEqualTo(2);
    assertThat(info.memory()).isEqualTo(3L);
    assertThat(info.disk()).isEqualTo(4L);
    assertThat(MachineInfo.none().name()).isNull();
    assertThat(MachineInfo.none()).isSameAs(MachineInfo.none());
  }

  @Test
  void requestKindsRoundTripTheirWireNamesAndUnknownNamesAreNull() {
    for (RequestKind kind : RequestKind.values()) {
      assertThat(RequestKind.fromWire(kind.wireName())).isEqualTo(kind);
    }
    assertThat(RequestKind.fromWire("bogus")).isNull();
    assertThat(RequestKind.fromWire(null)).isNull();
  }

  @Test
  void theSdkIdentifierNamesTheJavaSdk() {
    assertThat(SdkId.value()).startsWith("tamga-java/");
  }
}
