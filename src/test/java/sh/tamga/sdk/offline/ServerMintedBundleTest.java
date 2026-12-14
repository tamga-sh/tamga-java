package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.support.OfflineVectors;

/**
 * Bundles made by the server's own encoders, with real encrypted licence and machine files, taken
 * through the whole import: request text, pending state, bundle, pair verification.
 */
class ServerMintedBundleTest {

  private static final ObjectMapper JSON = new ObjectMapper();

  private static String text(String name) {
    return new String(OfflineVectors.bytes("server-minted/" + name), StandardCharsets.UTF_8)
        .trim();
  }

  private static JsonNode manifest() throws IOException {
    return JSON.readTree(OfflineVectors.bytes("server-minted/manifest.json"));
  }

  private static long requestIat(String requestText) throws IOException {
    return JSON.readTree(Base64.getUrlDecoder().decode(
        requestText.substring(RequestEncoder.PREFIX.length()))).path("iat").asLong();
  }

  private static OfflineActivator activator(JsonNode manifest, String fingerprint,
      MemoryStateBackend state, long[] clock) {
    return new OfflineActivator(OfflineConfig.builder()
        .accountId(manifest.path("account_id").asText())
        .productId(manifest.path("product_id").asText())
        .licenseKey(manifest.path("license_key").asText()).fingerprint(fingerprint)
        .trustedKeys(SigningKeySet.ofPublicKeys(manifest.path("public_key_b64").asText()))
        .state(state).clock(() -> clock[0]).build());
  }

  /** Seeds the pending request of {@code vectorCase} into the activator's state. */
  private static void seedPending(JsonNode manifest, JsonNode vectorCase, String fingerprint,
      MemoryStateBackend state) throws IOException {
    StateSealer sealer = new StateSealer(manifest.path("license_key").asText(),
        manifest.path("account_id").asText(), manifest.path("product_id").asText(), fingerprint,
        new SecureRandom());
    byte[] existing = state.snapshot();
    StateRecord record = existing == null ? StateRecord.empty() : sealer.open(existing);
    RequestKind kind = RequestKind.fromWire(vectorCase.path("kind").asText());
    boolean renewal = kind == RequestKind.RENEW;
    record.pending = new StateRecord.Pending(kind, vectorCase.path("request_nonce").asText(),
        vectorCase.path("request_digest").asText(),
        requestIat(vectorCase.path("request_text").asText()),
        vectorCase.path("request_text").asText(),
        renewal ? manifest.path("license_id").asText() : null,
        renewal ? manifest.path("machine_id").asText() : null);
    state.set(sealer.seal(record));
  }

  private static void run(JsonNode manifest, String name, MemoryStateBackend state,
      long[] clock) throws IOException {
    JsonNode vectorCase = manifest.path("cases").path(name);
    String fingerprint = vectorCase.path("device_fingerprint").asText();
    String requestText = text(vectorCase.path("request_file").asText());
    assertThat(requestText).as(name).isEqualTo(vectorCase.path("request_text").asText());
    assertThat(RequestEncoder.digest(requestText)).as(name)
        .isEqualTo(vectorCase.path("request_digest").asText());
    seedPending(manifest, vectorCase, fingerprint, state);
    clock[0] = vectorCase.path("valid_at").asLong();
    OfflineActivator activator = activator(manifest, fingerprint, state, clock);
    String bundle = text(vectorCase.path("bundle_file").asText());
    String expect = vectorCase.path("expect").asText();

    if ("ok".equals(expect)) {
      VerifiedOffline verified = activator.importBundle(bundle);
      assertThat(verified.bundle().jti()).as(name).isEqualTo(vectorCase.path("jti").asText());
      assertThat(verified.bundle().expiresAt()).as(name).isEqualTo(vectorCase.path("exp").asLong());
      assertThat(verified.license().license().id()).isEqualTo(manifest.path("license_id")
          .asText());
      assertThat(activator.verifyInstalled().bundle().kind().wireName()).isEqualTo(
          vectorCase.path("kind").asText());
    } else if ("refused".equals(expect)) {
      assertThatThrownBy(() -> activator.importBundle(bundle)).as(name)
          .isInstanceOf(RuntimeException.class);
    } else {
      assertThatThrownBy(() -> activator.importBundle(bundle)).as(name)
          .isInstanceOf(OfflineException.class)
          .extracting(e -> ((OfflineException) e).errorCode()).isEqualTo(expect);
    }
  }

  @Test
  void everyServerMintedCaseBehavesAsItsManifestSays() throws IOException {
    JsonNode manifest = manifest();
    int ran = 0;
    java.util.Iterator<String> names = manifest.path("cases").fieldNames();
    while (names.hasNext()) {
      String name = names.next();
      MemoryStateBackend state = new MemoryStateBackend();
      long[] clock = {0};
      JsonNode after = manifest.path("cases").path(name).path("after");
      if (!after.isNull()) {
        run(manifest, after.asText(), state, clock);
      }
      run(manifest, name, state, clock);
      ran++;
    }
    assertThat(ran).isEqualTo(4);
  }

  @Test
  void theRequestTextOfEveryCaseIsWellFormedRequest() throws IOException {
    JsonNode manifest = manifest();
    java.util.Iterator<String> names = manifest.path("cases").fieldNames();
    while (names.hasNext()) {
      JsonNode vectorCase = manifest.path("cases").path(names.next());
      String requestText = vectorCase.path("request_text").asText();

      assertThat(requestText).startsWith(RequestEncoder.PREFIX);
      assertThat(requestText.length()).isLessThanOrEqualTo(RequestEncoder.MAX_REQUEST_BYTES);
      assertThat(RequestEncoder.isCanonicalNonce(vectorCase.path("request_nonce").asText()))
          .isTrue();
    }
  }
}
