package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.error.TamgaResponseSignatureException;
import sh.tamga.sdk.support.Vectors;

/**
 * Every way a signed envelope can be malformed is a refusal, never a pass and never a fall back to
 * the unsigned body: the shape is exactly {@code {"meta":{"signed":{four strings}}}}.
 */
class ResponseSignatureEdgeCaseTest {

  private static final JsonNode VECTORS = Vectors.load("response-signature.json");
  private static final JsonNode GOOD = VECTORS.get("cases").get(0);
  private static final String NONCE = "q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d";
  private static final byte[] REQUEST_BODY =
      GOOD.get("request").get("body").asText().getBytes(StandardCharsets.UTF_8);
  private static final String PATH = GOOD.get("request").get("path").asText();
  private static final String ENVELOPE = GOOD.get("response").get("envelope").asText();
  private static final String SIGNED = signedObject();

  /** The {@code {"body":...,...}} object text as the server wrote it. */
  private static String signedObject() {
    String prefix = "{\"meta\":{\"signed\":";
    if (!ENVELOPE.startsWith(prefix) || !ENVELOPE.endsWith("}}")) {
      throw new IllegalStateException("unexpected envelope layout");
    }
    return ENVELOPE.substring(prefix.length(), ENVELOPE.length() - 2);
  }

  private static SigningKeySet keys() {
    return SigningKeySet.ofPublicKeys(VECTORS.get("public_key_b64").asText());
  }

  private static void verify(SigningKeySet keys, String path, String envelope) {
    ResponseSignatureVerifier.verify(keys, "POST", path, REQUEST_BODY, NONCE, 200,
        envelope == null ? null : envelope.getBytes(StandardCharsets.UTF_8));
  }

  private static void assertInvalid(String envelope) {
    assertThatThrownBy(() -> verify(keys(), PATH, envelope)).describedAs(envelope)
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }

  @Test
  void theUnmodifiedEnvelopeVerifies() {
    assertThatCode(() -> verify(keys(), PATH, ENVELOPE)).doesNotThrowAnyException();
  }

  @Test
  void duplicatedMemberAtAnyLevelIsRefused() {
    String inner = SIGNED.substring(1);
    assertInvalid("{\"meta\":{\"signed\":" + SIGNED + "},\"meta\":{\"signed\":" + SIGNED + "}}");
    assertInvalid("{\"meta\":{\"signed\":" + SIGNED + ",\"signed\":" + SIGNED + "}}");
    assertInvalid("{\"meta\":{\"signed\":{\"body\":\"e30=\"," + inner + "}}");
  }

  @Test
  void anUnknownMemberAtAnyLevelIsRefused() {
    String inner = SIGNED.substring(0, SIGNED.length() - 1);
    assertInvalid("{\"meta\":{\"signed\":" + SIGNED + "},\"data\":{}}");
    assertInvalid("{\"meta\":{\"signed\":" + SIGNED + ",\"ts\":\"2025-11-30T00:00:00Z\"}}");
    assertInvalid("{\"meta\":{\"signed\":" + inner + ",\"keyid\":\"x\"}}}");
  }

  @Test
  void missingOrNonStringMemberIsRefused() {
    for (String member : new String[] {"body", "content_digest", "signature_input",
        "signature"}) {
      String renamed = SIGNED.replace("\"" + member + "\":", "\"x" + member + "\":");
      assertInvalid("{\"meta\":{\"signed\":" + renamed + "}}");
    }
    assertInvalid("{\"meta\":{\"signed\":{\"body\":1,\"content_digest\":\"a\","
        + "\"signature_input\":\"b\",\"signature\":\"c\"}}}");
    assertInvalid("{\"meta\":{\"signed\":null}}");
    assertInvalid("{\"meta\":{\"signed\":[]}}");
    assertInvalid("{\"meta\":[]}");
    assertInvalid("[]");
    assertInvalid("{}");
  }

  @Test
  void trailingContentOrBrokenJsonIsRefused() {
    assertInvalid(ENVELOPE + "{}");
    assertInvalid(ENVELOPE + " x");
    assertInvalid(ENVELOPE.substring(0, ENVELOPE.length() - 1));
    assertInvalid("");
    assertInvalid(null);
  }

  @Test
  void bodyThatIsNotPaddedStandardBase64IsRefused() {
    JsonNode body = GOOD.get("response").get("body");
    String standard = Base64.getEncoder()
        .encodeToString(body.asText().getBytes(StandardCharsets.UTF_8));
    String urlSafe = standard.replace('+', '-').replace('/', '_');
    String unpadded = standard.replace("=", "");

    for (String bad : new String[] {urlSafe, unpadded, standard + "\n", "e30"}) {
      if (!bad.equals(standard)) {
        assertInvalid(ENVELOPE.replace(standard, bad));
      }
    }
  }

  @Test
  void pathWithoutV1SegmentIsInvalid() {
    assertThatThrownBy(() -> verify(keys(), "/health", ENVELOPE))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
    assertThatThrownBy(() -> verify(keys(), null, ENVELOPE))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }

  @Test
  void signatureThatIsNotBase64OfTheMlDsaWidthIsInvalid() {
    String signature = SIGNED.replaceAll(".*\"signature\":\"([^\"]*)\".*", "$1");
    for (String wrong : new String[] {"sig1=garbage", "sig1=:AAAA:", "sig1=:AAA=A:",
        "sig1=:AAAAAA:", sig(96), sig(4626), sig(4628),
        signature.substring(0, signature.length() - 2) + ":"}) {
      assertInvalid(ENVELOPE.replace(signature, wrong));
    }
  }

  private static String sig(int length) {
    return "sig1=:" + Base64.getEncoder().encodeToString(new byte[length]) + ":";
  }

  @Test
  void anEmptyKeySetCannotVerifyAnything() {
    assertThatThrownBy(() -> verify(SigningKeySet.empty(), PATH, ENVELOPE))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
    assertThatThrownBy(() -> verify(null, PATH, ENVELOPE))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }

  @Test
  void differentRequestBodyThanTheOneSentFailsTheSignature() {
    byte[] stripped = "{\"key\":\"TAMGA-VECTOR-KEY-0001\"}".getBytes(StandardCharsets.UTF_8);

    assertThatThrownBy(() -> ResponseSignatureVerifier.verify(keys(), "POST", PATH, stripped,
        NONCE, 200, ENVELOPE.getBytes(StandardCharsets.UTF_8)))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }

  @Test
  void bodylessRequestExpectsTheFourComponentForm() {
    byte[] envelope = ENVELOPE.getBytes(StandardCharsets.UTF_8);
    assertThatThrownBy(() -> ResponseSignatureVerifier.verify(keys(), "POST", PATH, null, NONCE,
        200, envelope)).isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
    assertThatThrownBy(() -> ResponseSignatureVerifier.verify(keys(), "POST", PATH, new byte[0],
        NONCE, 200, envelope))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }

  @Test
  void anotherStatusThanTheSignedOneFailsTheSignature() {
    assertThatThrownBy(() -> ResponseSignatureVerifier.verify(keys(), "POST", PATH, REQUEST_BODY,
        NONCE, 201, ENVELOPE.getBytes(StandardCharsets.UTF_8)))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }
}
