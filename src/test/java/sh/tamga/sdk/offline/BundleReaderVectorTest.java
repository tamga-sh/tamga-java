package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.model.SigningKey;
import sh.tamga.sdk.support.OfflineVectors;

/** Every case of {@code offline-bundle-v1.json}, made by an implementation independent of us. */
class BundleReaderVectorTest {

  private static final ObjectMapper JSON = new ObjectMapper();

  private static SigningKeySet trusted(JsonNode vectorCase) {
    List<String> keys = new ArrayList<>();
    for (JsonNode key : vectorCase.path("trusted_keys")) {
      keys.add(key.asText());
    }
    return keys.isEmpty() ? SigningKeySet.empty() : SigningKeySet.ofPublicKeys(keys);
  }

  @Test
  void everyValidBundleOpensAndCarriesTheDecodedPayload() {
    int opened = 0;
    for (JsonNode vectorCase : OfflineVectors.bundles().path("cases")) {
      if (!"ok".equals(vectorCase.path("expect").asText())) {
        continue;
      }
      String name = vectorCase.path("name").asText();
      BundleReader.Opened bundle = BundleReader.open(vectorCase.path("bundle").asText(),
          trusted(vectorCase), BundleReader.KeyUse.IMPORT);

      JsonNode attributes = vectorCase.path("payload").path("data").path("attributes");
      JsonNode meta = vectorCase.path("payload").path("meta");
      assertThat(bundle.info.kind().wireName()).as(name)
          .isEqualTo(attributes.path("kind").asText());
      assertThat(bundle.info.jti()).as(name).isEqualTo(meta.path("jti").asText());
      assertThat(bundle.info.issuedAt()).as(name).isEqualTo(meta.path("iat").asLong());
      assertThat(bundle.info.expiresAt()).as(name)
          .isEqualTo(meta.has("exp") ? Long.valueOf(meta.path("exp").asLong()) : null);
      assertThat(bundle.info.keyId()).as(name).isEqualTo(meta.path("kid").asText());
      assertThat(bundle.info.licenseId()).as(name)
          .isEqualTo(attributes.path("license_id").asText());
      assertThat(bundle.info.machineId()).as(name)
          .isEqualTo(attributes.path("machine_id").asText());
      assertThat(bundle.info.requestNonce()).as(name)
          .isEqualTo(attributes.path("request_nonce").asText());
      assertThat(bundle.info.requestDigest()).as(name)
          .isEqualTo(attributes.path("request_digest").asText());
      assertThat(bundle.accountId).as(name).isEqualTo(attributes.path("account_id").asText());
      assertThat(bundle.productId).as(name).isEqualTo(attributes.path("product_id").asText());
      assertThat(bundle.fingerprint).as(name).isEqualTo(attributes.path("fingerprint").asText());
      assertThat(bundle.licenseFile).as(name).isEqualTo(attributes.path("license_file").asText());
      assertThat(bundle.machineFile).as(name).isEqualTo(attributes.path("machine_file").asText());
      opened++;
    }
    assertThat(opened).isEqualTo(5);
  }

  @Test
  void everyRefusalIsTheSameSingleErrorWithTheSameFixedMessage() {
    String message = null;
    int refused = 0;
    for (JsonNode vectorCase : OfflineVectors.bundles().path("cases")) {
      String expect = vectorCase.path("expect").asText();
      if ("ok".equals(expect)) {
        continue;
      }
      assertThat(expect).isEqualTo("OFFLINE_BUNDLE_INVALID");
      String name = vectorCase.path("name").asText();
      for (BundleReader.KeyUse use : BundleReader.KeyUse.values()) {
        OfflineException failure = null;
        try {
          BundleReader.open(vectorCase.path("bundle").asText(), trusted(vectorCase), use);
        } catch (OfflineException e) {
          failure = e;
        }
        assertThat(failure).as(name + "/" + use).isNotNull();
        assertThat(failure.code()).as(name).isEqualTo(OfflineException.Code.BUNDLE_INVALID);
        assertThat(failure.errorCode()).isEqualTo("OFFLINE_BUNDLE_INVALID");
        if (message == null) {
          message = failure.getMessage();
        }
        assertThat(failure.getMessage()).as(name).isEqualTo(message);
        assertThat(failure.getCause()).as(name + " must not leak a cause").isNull();
        // A9/A24: the bare error, for everything at or before the signature check as for the rest.
        assertThat(failure.getMessage()).as(name)
            .isEqualTo("The offline bundle is not valid (OFFLINE_BUNDLE_INVALID).");
      }
      refused++;
    }
    assertThat(refused).isEqualTo(22);
  }

  @Test
  void retiredKeyOpensInstalledBundleButNotFreshImport() throws Exception {
    JsonNode vectorCase = OfflineVectors.caseNamed(OfflineVectors.bundles(), "valid_activate");
    String publicKey = vectorCase.path("trusted_keys").get(0).asText();
    ObjectNode attributes = JSON.createObjectNode();
    attributes.put("algorithm", SigningKey.ML_DSA_87_ALGORITHM);
    attributes.put("publicKey", publicKey);
    attributes.put("status", SigningKey.RETIRED_STATUS);
    attributes.put("created", "2026-01-01T00:00:00Z");
    attributes.put("retired", "2026-06-01T00:00:00Z");
    ObjectNode resource = JSON.createObjectNode();
    resource.put("id", MlDsa87.keyId(java.util.Base64.getDecoder().decode(publicKey)));
    resource.set("attributes", attributes);
    SigningKeySet retired =
        SigningKeySet.of(Collections.singletonList(SigningKey.fromResourceNode(resource)));
    String bundle = vectorCase.path("bundle").asText();

    assertThat(retired.size()).isEqualTo(1);
    assertThatThrownBy(() -> BundleReader.open(bundle, retired, BundleReader.KeyUse.IMPORT))
        .isInstanceOf(OfflineException.class)
        .extracting(e -> ((OfflineException) e).code())
        .isEqualTo(OfflineException.Code.BUNDLE_INVALID);
    assertThat(BundleReader.open(bundle, retired, BundleReader.KeyUse.INSTALLED).info.jti())
        .isEqualTo(vectorCase.path("payload").path("meta").path("jti").asText());
  }

  @Test
  void nullTextAndNullKeySetAreRefusedLikeAnyOtherForgery() {
    JsonNode vectorCase = OfflineVectors.caseNamed(OfflineVectors.bundles(), "valid_activate");

    assertThatThrownBy(() -> BundleReader.open(null, trusted(vectorCase),
        BundleReader.KeyUse.IMPORT)).isInstanceOf(OfflineException.class);
    assertThatThrownBy(() -> BundleReader.open(vectorCase.path("bundle").asText(), null,
        BundleReader.KeyUse.IMPORT)).isInstanceOf(OfflineException.class);
  }
}
