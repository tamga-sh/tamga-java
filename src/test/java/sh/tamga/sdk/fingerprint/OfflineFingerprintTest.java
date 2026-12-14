package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.offline.MemoryStateBackend;
import sh.tamga.sdk.offline.OfflineActivator;
import sh.tamga.sdk.offline.OfflineConfig;
import sh.tamga.sdk.offline.OfflineRequest;
import sh.tamga.sdk.offline.RequestKind;
import sh.tamga.sdk.testing.TestKeySets;
import sh.tamga.sdk.testing.TestSigningKey;

/** A detected fingerprint travels with its scheme and source; a custom one does not. */
class OfflineFingerprintTest {

  private static JsonNode payloadOf(OfflineRequest request) throws IOException {
    return new ObjectMapper().readTree(Base64.getUrlDecoder().decode(
        request.text().substring("tor1.".length())));
  }

  private static OfflineActivator activator(OfflineConfig.Builder builder) {
    return new OfflineActivator(builder.accountId("01936f3e-0000-7000-8000-00000000a001")
        .productId("01936f3e-0000-7000-8000-00000000d001").licenseKey("k")
        .trustedKeys(TestKeySets.active(TestSigningKey.generate()))
        .state(new MemoryStateBackend()).build());
  }

  @Test
  void detectedFingerprintIsSentWithTheHardwareSchemeAndItsSource() throws IOException {
    HardwareFingerprint detected = new HardwareFingerprint("a".repeat(64),
        Source.BOOT_DISK_SERIAL);

    JsonNode payload = payloadOf(activator(OfflineConfig.builder().fingerprint(detected))
        .createRequest(RequestKind.ACTIVATE));

    assertThat(payload.path("fingerprint").asText()).isEqualTo("a".repeat(64));
    assertThat(payload.path("fingerprint_meta").path("scheme").asText())
        .isEqualTo(HardwareFingerprint.SCHEME);
    assertThat(payload.path("fingerprint_meta").path("source").asText())
        .isEqualTo(Source.BOOT_DISK_SERIAL.label());
  }

  @Test
  void customFingerprintIsSentWithTheCustomSchemeAndNoSource() throws IOException {
    JsonNode payload = payloadOf(activator(OfflineConfig.builder().fingerprint("my-own"))
        .createRequest(RequestKind.ACTIVATE));

    assertThat(payload.path("fingerprint_meta").path("scheme").asText())
        .isEqualTo(FingerprintMetadata.CUSTOM_SCHEME);
    assertThat(payload.path("fingerprint_meta").has("source")).isFalse();
  }
}
