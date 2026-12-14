package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.testing.TestBundles;
import sh.tamga.sdk.testing.TestKeySets;
import sh.tamga.sdk.testing.TestSigningKey;

/** Every way a correctly signed bundle can still be malformed ends in the one bundle error. */
class BundleReaderRefusalTest {

  private static final ObjectMapper JSON = new ObjectMapper();
  private static final String GOOD_NONCE = "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA";

  private final TestSigningKey signer = TestSigningKey.generate();

  private ObjectNode payload() throws IOException {
    String bundle = TestBundles.builder(signer).issuedAt(1_790_000_000L).build();
    ObjectNode envelope = (ObjectNode) JSON.readTree(
        Base64.getDecoder().decode(bundle.split("\n")[1]));
    return (ObjectNode) JSON.readTree(Base64.getDecoder().decode(envelope.get("enc").asText()));
  }

  private String signed(JsonNode payload) throws IOException {
    return TestBundles.signedPayload(signer, JSON.writeValueAsBytes(payload));
  }

  private void assertInvalid(String text) {
    assertThatThrownBy(() -> BundleReader.open(text, TestKeySets.active(signer),
        BundleReader.KeyUse.IMPORT)).isInstanceOf(OfflineException.class)
        .extracting(e -> ((OfflineException) e).code())
        .isEqualTo(OfflineException.Code.BUNDLE_INVALID);
  }

  private void assertMutationRefused(Consumer<ObjectNode> mutation) throws IOException {
    ObjectNode payload = payload();
    mutation.accept(payload);
    assertInvalid(signed(payload));
  }

  private static ObjectNode attributes(ObjectNode payload) {
    return (ObjectNode) payload.get("data").get("attributes");
  }

  private static ObjectNode meta(ObjectNode payload) {
    return (ObjectNode) payload.get("meta");
  }

  @Test
  void wellFormedPayloadIsTheBaselineForTheMutations() throws IOException {
    BundleReader.Opened opened = BundleReader.open(signed(payload()), TestKeySets.active(signer),
        BundleReader.KeyUse.IMPORT);

    assertThat(opened.info.kind()).isEqualTo(RequestKind.ACTIVATE);
  }

  @Test
  void textThatIsNotAnArmouredBundleIsRefused() {
    final String good = TestBundles.builder(signer).build();
    assertInvalid(null);
    assertInvalid("");
    assertInvalid("-----BEGIN TAMGA OFFLINE BUNDLE----------END TAMGA OFFLINE BUNDLE-----");
    assertInvalid("x" + good);
    assertInvalid(good.replace("-----END TAMGA OFFLINE BUNDLE-----", ""));
    assertInvalid(good.replace("BEGIN TAMGA", "BEGIN OTHER"));
    // Header and footer sharing their dashes: both ends match, but there is no body between.
    assertInvalid("-----BEGIN TAMGA OFFLINE BUNDLE-----END TAMGA OFFLINE BUNDLE-----");
  }

  @Test
  void everyKindOfAsciiWhitespaceAroundAndInsideTheBodyIsTolerated() {
    String good = TestBundles.builder(signer).build();
    String body = good.split("\n")[1];
    String spread = "\f\t \r\n-----BEGIN TAMGA OFFLINE BUNDLE-----\r\n"
        + body.substring(0, 10) + "\t" + body.substring(10, 20) + " \f" + body.substring(20)
        + "\r\n-----END TAMGA OFFLINE BUNDLE-----\t\n\f";

    assertThat(BundleReader.open(spread, TestKeySets.active(signer),
        BundleReader.KeyUse.IMPORT).info.kind()).isEqualTo(RequestKind.ACTIVATE);
  }

  @Test
  void textOverOneMebibyteInCharactersOrInBytesIsRefused() {
    StringBuilder tooLong = new StringBuilder("-----BEGIN TAMGA OFFLINE BUNDLE-----\n");
    for (int i = 0; i < 1_048_577; i++) {
      tooLong.append('A');
    }
    assertInvalid(tooLong.toString());
    StringBuilder tooManyBytes = new StringBuilder();
    for (int i = 0; i < 600_000; i++) {
      tooManyBytes.append((char) 0xe9);
    }
    assertInvalid(tooManyBytes.toString());
  }

  @Test
  void envelopesThatAreNotTheThreeTextMembersAreRefused() throws IOException {
    String good = TestBundles.builder(signer).build();
    ObjectNode envelope = (ObjectNode) JSON.readTree(
        Base64.getDecoder().decode(good.split("\n")[1]));
    for (String member : new String[] {"enc", "sig", "alg"}) {
      ObjectNode without = envelope.deepCopy();
      without.remove(member);
      assertInvalid(armour(without));
      ObjectNode numeric = envelope.deepCopy();
      numeric.put(member, 7);
      assertInvalid(armour(numeric));
    }
    assertInvalid(armour(JSON.createArrayNode()));
    assertInvalid(armour(JSON.getNodeFactory().textNode("text")));
    ObjectNode otherAlg = envelope.deepCopy();
    otherAlg.put("alg", "base64+ed25519");
    assertInvalid(armour(otherAlg));
  }

  private static String armour(JsonNode envelope) throws IOException {
    return "-----BEGIN TAMGA OFFLINE BUNDLE-----\n"
        + Base64.getEncoder().encodeToString(JSON.writeValueAsBytes(envelope))
        + "\n-----END TAMGA OFFLINE BUNDLE-----\n";
  }

  @Test
  void payloadsThatAreNotTheResourceShapeAreRefused() throws IOException {
    assertInvalid(signed(JSON.createArrayNode()));
    assertInvalid(TestBundles.signedPayload(signer, "null".getBytes(StandardCharsets.UTF_8)));
    assertMutationRefused(p -> p.remove("data"));
    assertMutationRefused(p -> p.remove("meta"));
    assertMutationRefused(p -> p.put("data", "text"));
    assertMutationRefused(p -> p.put("meta", "text"));
    assertMutationRefused(p -> ((ObjectNode) p.get("data")).put("type", "licenses"));
    assertMutationRefused(p -> ((ObjectNode) p.get("data")).remove("attributes"));
    assertMutationRefused(p -> ((ObjectNode) p.get("data")).put("attributes", "text"));
    assertMutationRefused(p -> ((ObjectNode) p.get("data")).put("id",
        "01936f3e-0000-7000-8000-00000000f999"));
  }

  @Test
  void metaMembersOutOfRangeOrOfTheWrongTypeAreRefused() throws IOException {
    assertMutationRefused(p -> meta(p).put("iat", "1790000000"));
    assertMutationRefused(p -> meta(p).put("iat", 1.5));
    assertMutationRefused(p -> meta(p).put("iat", -1));
    assertMutationRefused(p -> meta(p).put("iat", new java.math.BigInteger("1" + zeros(30))));
    assertMutationRefused(p -> meta(p).remove("iat"));
    assertMutationRefused(p -> meta(p).put("exp", meta(p).get("iat").asLong()));
    assertMutationRefused(p -> meta(p).put("exp", "later"));
    assertMutationRefused(p -> meta(p).remove("kid"));
    assertMutationRefused(p -> meta(p).put("kid", 5));
    assertMutationRefused(p -> meta(p).put("jti", "NOT-A-UUID"));
  }

  private static String zeros(int count) {
    return new String(new char[count]).replace('\0', '0');
  }

  @Test
  void attributesThatAreMissingOrMalformedAreRefused() throws IOException {
    for (String member : new String[] {"kind", "request_nonce", "request_digest", "fingerprint",
        "license_file", "machine_file", "account_id", "product_id", "license_id", "machine_id"}) {
      assertMutationRefused(p -> attributes(p).remove(member));
      assertMutationRefused(p -> attributes(p).put(member, 3));
    }
    assertMutationRefused(p -> attributes(p).put("kind", "deactivate"));
    assertMutationRefused(p -> attributes(p).put("kind", "teleport"));
    assertMutationRefused(p -> attributes(p).put("request_nonce", GOOD_NONCE + "="));
    assertMutationRefused(p -> attributes(p).put("request_nonce", "short"));
    String upper = "A".repeat(64);
    assertMutationRefused(p -> attributes(p).put("request_digest", upper));
    assertMutationRefused(p -> attributes(p).put("request_digest", "ab"));
    assertMutationRefused(p -> attributes(p).put("request_digest", "g".repeat(64)));
    assertMutationRefused(p -> attributes(p).put("request_digest", "/".repeat(64)));
    assertMutationRefused(p -> attributes(p).put("request_digest", ":".repeat(64)));
    assertMutationRefused(p -> attributes(p).put("account_id",
        "01936F3E-0000-7000-8000-00000000A001"));
  }

  @Test
  void arrayWhereAnObjectBelongsIsRefused() throws IOException {
    ArrayNode array = JSON.createArrayNode();
    assertMutationRefused(p -> p.set("data", array));
    assertMutationRefused(p -> p.set("meta", array));
    assertMutationRefused(p -> ((ObjectNode) p.get("data")).set("attributes", array));
  }
}
