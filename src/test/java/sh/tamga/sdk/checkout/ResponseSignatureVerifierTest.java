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

/** The six shared response-signature vectors, driven straight at the verifier. */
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

  private static void verify(JsonNode vector, SigningKeySet keys) {
    JsonNode request = vector.get("request");
    JsonNode response = vector.get("response");
    JsonNode headers = response.get("headers");
    Matcher nonce = NONCE.matcher(request.get("tamga_accept_signature").asText());
    assertThat(nonce.find()).isTrue();
    ResponseSignatureVerifier.verify(keys, request.get("method").asText(),
        request.get("path").asText(), nonce.group(1), response.get("status").asInt(),
        headers.get("Content-Digest").asText(), headers.get("Signature-Input").asText(),
        headers.get("Signature").asText(),
        response.get("body").asText().getBytes(StandardCharsets.UTF_8));
  }

  @ParameterizedTest
  @MethodSource("cases")
  void everyCaseHasTheExpectedOutcome(JsonNode vector) {
    String name = vector.get("name").asText();
    switch (name) {
      case "valid":
      case "valid_but_other_product":
        assertThatCode(() -> verify(vector, keys())).doesNotThrowAnyException();
        break;
      case "tampered_body_valid_flipped":
      case "replayed_with_other_request_nonce":
      case "replayed_on_other_path":
      case "created_far_from_meta_ts":
        assertThatThrownBy(() -> verify(vector, keys()))
            .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
            .satisfies(e -> assertThat(((TamgaResponseSignatureException) e).errorCode())
                .isEqualTo("RESPONSE_SIGNATURE_INVALID"));
        break;
      default:
        throw new AssertionError("vector case without a test: " + name);
    }
  }

  @Test
  void theVectorFileHasSixCases() {
    assertThat(VECTORS.get("cases")).hasSize(6);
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
        good.get("request").get("path").asText(), "q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d", 200,
        headers.get("Content-Digest").asText(), relaxed, headers.get("Signature").asText(),
        good.get("response").get("body").asText().getBytes(StandardCharsets.UTF_8)))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }

  @Test
  void proxyThatPrefixesThePathStillMatchesBecauseOnlyFromV1OnIsSigned() {
    JsonNode good = VECTORS.get("cases").get(0);
    JsonNode headers = good.get("response").get("headers");

    assertThatCode(() -> ResponseSignatureVerifier.verify(keys(), "POST",
        "/tamga-proxy" + good.get("request").get("path").asText(),
        "q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d", 200, headers.get("Content-Digest").asText(),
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
