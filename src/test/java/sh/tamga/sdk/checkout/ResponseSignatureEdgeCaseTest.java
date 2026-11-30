package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.error.TamgaResponseSignatureException;
import sh.tamga.sdk.support.Vectors;

/** Every way a signed response can be malformed is a refusal, never a pass. */
class ResponseSignatureEdgeCaseTest {

  private static final JsonNode GOOD = Vectors.load("response-signature.json").get("cases").get(0);
  private static final String NONCE = "q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d";
  private static final byte[] REQUEST_BODY =
      GOOD.get("request").get("body").asText().getBytes(StandardCharsets.UTF_8);
  private static final String PATH = GOOD.get("request").get("path").asText();
  private static final String DIGEST =
      GOOD.get("response").get("headers").get("Content-Digest").asText();
  private static final String INPUT =
      GOOD.get("response").get("headers").get("Signature-Input").asText();
  private static final String SIGNATURE =
      GOOD.get("response").get("headers").get("Signature").asText();
  private static final byte[] BODY =
      GOOD.get("response").get("body").asText().getBytes(StandardCharsets.UTF_8);

  private static SigningKeySet keys() {
    return SigningKeySet.ofPublicKeys(
        Vectors.load("response-signature.json").get("public_key_b64").asText());
  }

  private static void verify(SigningKeySet keys, String path, String digest, String input,
      String signature, byte[] body) {
    ResponseSignatureVerifier.verify(keys, "POST", path, REQUEST_BODY, NONCE, 200, digest, input,
        signature, body);
  }

  private static void assertInvalid(Runnable call) {
    assertThatThrownBy(call::run)
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }

  @Test
  void missingSignatureHeaderIsInvalid() {
    assertInvalid(() -> verify(keys(), PATH, DIGEST, null, SIGNATURE, BODY));
    assertInvalid(() -> verify(keys(), PATH, DIGEST, INPUT, null, BODY));
    assertInvalid(() -> verify(keys(), PATH, null, INPUT, SIGNATURE, BODY));
  }

  @Test
  void pathWithoutV1SegmentIsInvalid() {
    assertInvalid(() -> verify(keys(), "/health", DIGEST, INPUT, SIGNATURE, BODY));
    assertInvalid(() -> verify(keys(), null, DIGEST, INPUT, SIGNATURE, BODY));
  }

  @Test
  void signatureHeaderThatIsNotBase64OfSixtyFourBytesIsInvalid() {
    assertInvalid(() -> verify(keys(), PATH, DIGEST, INPUT, "sig1=garbage", BODY));
    assertInvalid(() -> verify(keys(), PATH, DIGEST, INPUT, "sig1=:AAAA:", BODY));
    assertInvalid(() -> verify(keys(), PATH, DIGEST, INPUT, "sig1=:AAA=A:", BODY));
  }

  @Test
  void anEmptyKeySetCannotVerifyAnything() {
    assertInvalid(() -> verify(SigningKeySet.empty(), PATH, DIGEST, INPUT, SIGNATURE, BODY));
    assertInvalid(() -> verify(null, PATH, DIGEST, INPUT, SIGNATURE, BODY));
  }

  @Test
  void signedBodyThatIsNotJsonOrCarriesNoTimestampIsInvalid() {
    // The signature check precedes the body parse, so these bodies need their own valid
    // signatures to reach it -- an unsigned replacement is refused one step earlier, by the
    // digest. Either way the response is never returned.
    byte[] notJson = "not json".getBytes(StandardCharsets.UTF_8);
    byte[] noTs = "{\"meta\":{}}".getBytes(StandardCharsets.UTF_8);

    assertInvalid(() -> verify(keys(), PATH, DIGEST, INPUT, SIGNATURE, notJson));
    assertInvalid(() -> verify(keys(), PATH, DIGEST, INPUT, SIGNATURE, noTs));
  }

  @Test
  void differentRequestBodyThanTheOneSentFailsTheSignature() {
    byte[] stripped = "{\"key\":\"TAMGA-VECTOR-KEY-0001\"}".getBytes(StandardCharsets.UTF_8);

    assertInvalid(() -> ResponseSignatureVerifier.verify(keys(), "POST", PATH, stripped, NONCE,
        200, DIGEST, INPUT, SIGNATURE, BODY));
  }

  @Test
  void bodylessRequestExpectsTheFourComponentForm() {
    assertInvalid(() -> ResponseSignatureVerifier.verify(keys(), "POST", PATH, null, NONCE, 200,
        DIGEST, INPUT, SIGNATURE, BODY));
    assertInvalid(() -> ResponseSignatureVerifier.verify(keys(), "POST", PATH, new byte[0], NONCE,
        200, DIGEST, INPUT, SIGNATURE, BODY));
  }

  @Test
  void theDigestIsTheStandardBase64Sha256Form() {
    assertThat(ResponseSignatureVerifier.sha256Digest(BODY)).isEqualTo(DIGEST);
    assertThat(ResponseSignatureVerifier.isSigned(null, null)).isFalse();
    assertThat(ResponseSignatureVerifier.isSigned(INPUT, null)).isTrue();
    assertThat(ResponseSignatureVerifier.isSigned(null, SIGNATURE)).isTrue();
  }
}
