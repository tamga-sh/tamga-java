package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.error.TamgaResponseSignatureException;
import sh.tamga.sdk.support.Vectors;

/** The eleven shared response-signature vectors (version 2), driven straight at the verifier. */
class ResponseSignatureVerifierTest {

  private static final JsonNode VECTORS = Vectors.load("response-signature.json");
  private static final Pattern NONCE = Pattern.compile("nonce=\"([^\"]+)\"");

  static Stream<JsonNode> cases() {
    Stream.Builder<JsonNode> cases = Stream.builder();
    VECTORS.get("cases").forEach(cases::add);
    return cases.build();
  }

  private static SigningKeySet keys() {
    return SigningKeySet.ofPublicKeys(VECTORS.get("public_key_b64").asText());
  }

  static byte[] requestBody(JsonNode vector) {
    JsonNode body = vector.get("request").get("body");
    return body.isNull() ? null : body.asText().getBytes(StandardCharsets.UTF_8);
  }

  static String nonceOf(JsonNode vector) {
    Matcher nonce = NONCE.matcher(
        vector.get("request").get("headers").get("Tamga-Accept-Signature").asText());
    assertThat(nonce.find()).isTrue();
    return nonce.group(1);
  }

  private static void verify(JsonNode vector, SigningKeySet keys) {
    JsonNode request = vector.get("request");
    JsonNode response = vector.get("response");
    JsonNode headers = response.get("headers");
    ResponseSignatureVerifier.verify(keys, request.get("method").asText(),
        request.get("path").asText(), requestBody(vector), nonceOf(vector),
        response.get("status").asInt(), headers.get("Content-Digest").asText(),
        headers.get("Signature-Input").asText(), headers.get("Signature").asText(),
        response.get("body").asText().getBytes(StandardCharsets.UTF_8));
  }

  @ParameterizedTest
  @MethodSource("cases")
  void everyCaseHasTheExpectedOutcome(JsonNode vector) {
    String expected = vector.get("outcome").get("verification").asText();

    if ("OK".equals(expected)) {
      assertThatCode(() -> verify(vector, keys())).describedAs(vector.get("name").asText())
          .doesNotThrowAnyException();
    } else {
      assertThat(expected).isEqualTo("RESPONSE_SIGNATURE_INVALID");
      assertThatThrownBy(() -> verify(vector, keys()))
          .describedAs(vector.get("name").asText())
          .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
          .satisfies(e -> assertThat(((TamgaResponseSignatureException) e).errorCode())
              .isEqualTo("RESPONSE_SIGNATURE_INVALID"));
    }
  }

  @Test
  void theVectorFileIsVersionTwoWithElevenCases() {
    assertThat(VECTORS.get("version").asInt()).isEqualTo(2);
    assertThat(VECTORS.get("cases")).hasSize(11);
  }

  @Test
  void keySetWithoutTheSigningKeyRejectsTheGoodCase() {
    SigningKeySet other = SigningKeySet.ofPublicKeys(VECTORS.get("other_public_key_b64").asText());

    assertThatThrownBy(() -> verify(VECTORS.get("cases").get(0), other))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }

  @Test
  void keyIsFoundEvenWhenTheResponseNamesDifferentKeyId() {
    // kid is tried first, then every key: a stale or absent kid must not lose a good signature.
    SigningKeySet both = SigningKeySet.ofPublicKeys(VECTORS.get("other_public_key_b64").asText(),
        VECTORS.get("public_key_b64").asText());

    assertThatCode(() -> verify(VECTORS.get("cases").get(0), both)).doesNotThrowAnyException();
  }

  @Test
  void signatureInputThatIsNotTheStrictCanonicalFormIsRejected() {
    JsonNode good = VECTORS.get("cases").get(0);
    JsonNode headers = good.get("response").get("headers");
    String relaxed = headers.get("Signature-Input").asText().replace("alg=\"ed25519\"",
        "alg=\"ed25519\";tag=\"x\"");

    assertThatThrownBy(() -> ResponseSignatureVerifier.verify(keys(), "POST",
        good.get("request").get("path").asText(), requestBody(good), nonceOf(good), 200,
        headers.get("Content-Digest").asText(), relaxed, headers.get("Signature").asText(),
        good.get("response").get("body").asText().getBytes(StandardCharsets.UTF_8)))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }

  @Test
  void proxyThatPrefixesThePathStillMatchesBecauseOnlyFromV1OnIsSigned() {
    JsonNode good = VECTORS.get("cases").get(0);
    JsonNode headers = good.get("response").get("headers");

    assertThatCode(() -> ResponseSignatureVerifier.verify(keys(), "POST",
        "/tamga-proxy" + good.get("request").get("path").asText(), requestBody(good),
        nonceOf(good), 200, headers.get("Content-Digest").asText(),
        headers.get("Signature-Input").asText(), headers.get("Signature").asText(),
        good.get("response").get("body").asText().getBytes(StandardCharsets.UTF_8)))
        .doesNotThrowAnyException();
  }

  @Test
  void nonceIs32UnpaddedBase64UrlCharactersAndFreshEveryTime() {
    String first = ResponseSignatureVerifier.newNonce();
    String second = ResponseSignatureVerifier.newNonce();

    assertThat(first).matches("[A-Za-z0-9_-]{32}");
    assertThat(first).isNotEqualTo(second);
    assertThat(ResponseSignatureVerifier.acceptSignatureValue(first))
        .isEqualTo("algorithm=\"ed25519\"; nonce=\"" + first + "\"");
  }
}
