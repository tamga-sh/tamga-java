package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.support.OfflineVectors;

/** The server-independent bundles imported end to end, not just opened. */
class OfflineVectorImportTest {

  private static final String ACCOUNT = "01936f3e-0000-7000-8000-00000000a001";
  private static final String PRODUCT = "01936f3e-0000-7000-8000-00000000d001";

  private static SigningKeySet trusted(JsonNode vectorCase) {
    List<String> keys = new ArrayList<>();
    for (JsonNode key : vectorCase.path("trusted_keys")) {
      keys.add(key.asText());
    }
    return SigningKeySet.ofPublicKeys(keys);
  }

  private static OfflineConfig.Builder config(JsonNode document, JsonNode vectorCase,
      MemoryStateBackend state, long now) {
    return OfflineConfig.builder().accountId(ACCOUNT).productId(PRODUCT)
        .licenseKey(document.path("licence_key").asText())
        .fingerprint(document.path("fingerprint").asText()).trustedKeys(trusted(vectorCase))
        .state(state).clock(() -> now);
  }

  private static StateSealer sealer(JsonNode document) {
    return new StateSealer(document.path("licence_key").asText(), ACCOUNT, PRODUCT,
        document.path("fingerprint").asText(), new SecureRandom());
  }

  private static StateRecord.Pending pendingFor(JsonNode vectorCase) {
    JsonNode attributes = vectorCase.path("payload").path("data").path("attributes");
    return new StateRecord.Pending(RequestKind.fromWire(attributes.path("kind").asText()),
        attributes.path("request_nonce").asText(), attributes.path("request_digest").asText(),
        vectorCase.path("payload").path("meta").path("iat").asLong(), "tor1.vector",
        attributes.path("license_id").asText(), null);
  }

  @Test
  void everyActivationVectorImportsAndVerifiesAgain() {
    JsonNode document = OfflineVectors.bundles();
    int imported = 0;
    for (JsonNode vectorCase : document.path("cases")) {
      final String name = vectorCase.path("name").asText();
      if (!"ok".equals(vectorCase.path("expect").asText())
          || !"activate".equals(vectorCase.path("payload").path("data").path("attributes")
          .path("kind").asText())) {
        continue;
      }
      long iat = vectorCase.path("payload").path("meta").path("iat").asLong();
      MemoryStateBackend state = new MemoryStateBackend();
      StateRecord record = StateRecord.empty();
      record.pending = pendingFor(vectorCase);
      state.set(sealer(document).seal(record));
      OfflineActivator activator = new OfflineActivator(
          config(document, vectorCase, state, iat + 100).licenseId(
              vectorCase.path("payload").path("data").path("attributes").path("license_id")
                  .asText()).build());

      VerifiedOffline verified = activator.importBundle(vectorCase.path("bundle").asText());

      assertThat(verified.bundle().jti()).as(name)
          .isEqualTo(vectorCase.path("payload").path("meta").path("jti").asText());
      assertThat(activator.verifyInstalled().trustedNow()).as(name).isEqualTo(iat + 100);
      imported++;
    }
    assertThat(imported).isEqualTo(4);
  }

  @Test
  void theRenewalWithoutExpImportsOverTheInstalledActivation() {
    JsonNode document = OfflineVectors.bundles();
    JsonNode activate = OfflineVectors.caseNamed(document, "valid_activate");
    JsonNode renew = OfflineVectors.caseNamed(document, "valid_renew_without_exp");
    final long renewIat = renew.path("payload").path("meta").path("iat").asLong();
    MemoryStateBackend state = new MemoryStateBackend();
    StateRecord record = StateRecord.empty();
    JsonNode meta = activate.path("payload").path("meta");
    JsonNode attributes = activate.path("payload").path("data").path("attributes");
    record.installed = new StateRecord.Installed(activate.path("bundle").asText(),
        meta.path("jti").asText(), meta.path("iat").asLong(), meta.path("exp").asLong(),
        attributes.path("license_id").asText(), attributes.path("machine_id").asText());
    StateRecord.Pending pending = pendingFor(renew);
    record.pending = new StateRecord.Pending(pending.kind, pending.nonce, pending.digest,
        pending.created, pending.text, attributes.path("license_id").asText(),
        attributes.path("machine_id").asText());
    state.set(sealer(document).seal(record));
    OfflineActivator activator =
        new OfflineActivator(config(document, renew, state, renewIat + 100).build());

    VerifiedOffline verified = activator.importBundle(renew.path("bundle").asText());

    assertThat(verified.bundle().kind()).isEqualTo(RequestKind.RENEW);
    assertThat(verified.bundle().expiresAt()).isNull();
    assertThat(activator.status().expiry()).isEmpty();
    assertThat(activator.verifyInstalled().bundle().jti())
        .isEqualTo(renew.path("payload").path("meta").path("jti").asText());
  }

  @Test
  void theEmptyTrustedSetIsConfigurationErrorBeforeAnyBundleIsSeen() {
    JsonNode document = OfflineVectors.bundles();
    JsonNode vectorCase = OfflineVectors.caseNamed(document, "empty_trusted_set");

    assertThat(vectorCase.path("trusted_keys")).isEmpty();
    assertThatThrownBy(() -> config(document, vectorCase, new MemoryStateBackend(), 1).build())
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("trustedKeys");
  }

  @Test
  void vectorBundleForAnotherKeySetIsInvalidAtImport() {
    JsonNode document = OfflineVectors.bundles();
    JsonNode vectorCase = OfflineVectors.caseNamed(document, "valid_activate");
    MemoryStateBackend state = new MemoryStateBackend();
    StateRecord record = StateRecord.empty();
    record.pending = pendingFor(vectorCase);
    state.set(sealer(document).seal(record));
    SigningKeySet other = SigningKeySet.ofPublicKeys(document.path("other_public_key_spki_b64")
        .asText());
    OfflineActivator activator = new OfflineActivator(OfflineConfig.builder().accountId(ACCOUNT)
        .productId(PRODUCT).licenseKey(document.path("licence_key").asText())
        .fingerprint(document.path("fingerprint").asText()).trustedKeys(other).state(state)
        .clock(() -> 1_764_460_900L).build());

    assertThatThrownBy(() -> activator.importBundle(vectorCase.path("bundle").asText()))
        .isInstanceOf(OfflineException.class).extracting(e -> ((OfflineException) e).code())
        .isEqualTo(OfflineException.Code.BUNDLE_INVALID);
  }
}
