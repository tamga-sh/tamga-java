package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.error.TamgaResponseSignatureException;
import sh.tamga.sdk.model.SigningKey;
import sh.tamga.sdk.support.MlDsaVectors;
import sh.tamga.sdk.support.Vectors;

/**
 * The eleven shared response-signature vectors (version 4, body envelope) driven straight at the
 * verifier, plus the {@code wrong_context} response and the signed validation of {@code
 * ml_dsa_vectors.json}.
 */
class ResponseSignatureVerifierTest {

  private static final ObjectMapper JSON = new ObjectMapper();
  private static final JsonNode VECTORS = Vectors.load("response-signature.json");
  private static final Pattern NONCE = Pattern.compile("nonce=\"([^\"]+)\"");

  static Stream<JsonNode> cases() {
    Stream.Builder<JsonNode> cases = Stream.builder();
    VECTORS.get("cases").forEach(cases::add);
    cases.add(MlDsaVectors.root().get("signed_validation"));
    MlDsaVectors.root().path("wrong_context").path("validation_responses").forEach(cases::add);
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

  static byte[] envelopeOf(JsonNode vector) {
    return vector.get("response").get("envelope").asText().getBytes(StandardCharsets.UTF_8);
  }

  private static byte[] verify(JsonNode vector, SigningKeySet keys, byte[] envelope) {
    JsonNode request = vector.get("request");
    return ResponseSignatureVerifier.verify(keys, request.get("method").asText(),
        request.get("path").asText(), requestBody(vector), nonceOf(vector),
        vector.get("response").get("status").asInt(), envelope);
  }

  private static byte[] verify(JsonNode vector, SigningKeySet keys) {
    return verify(vector, keys, envelopeOf(vector));
  }

  /** The good case's envelope with one {@code meta.signed} member replaced. */
  private static byte[] withSigned(String member, String value) {
    try {
      JsonNode envelope = JSON.readTree(envelopeOf(good()));
      ((ObjectNode) envelope.get("meta").get("signed")).put(member, value);
      return JSON.writeValueAsBytes(envelope);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static String signedMember(String member) {
    try {
      return JSON.readTree(envelopeOf(good())).get("meta").get("signed").get(member).asText();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static JsonNode good() {
    return VECTORS.get("cases").get(0);
  }

  private static final String INPUT_STEP = "signature_input is not the form this request calls for";

  /** Asserts the envelope is refused at {@code step}, not merely refused somewhere later. */
  private static void assertInvalidAt(byte[] envelope, String step) {
    assertThatThrownBy(() -> verify(good(), keys(), envelope))
        .isExactlyInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining(step);
  }

  @ParameterizedTest
  @MethodSource("cases")
  void everyCaseHasTheExpectedOutcome(JsonNode vector) {
    String expected = vector.get("outcome").get("verification").asText();
    String name = vector.get("name").asText();

    if ("OK".equals(expected)) {
      byte[] inner = verify(vector, keys());
      assertThat(new String(inner, StandardCharsets.UTF_8)).describedAs(name)
          .isEqualTo(vector.get("response").get("body").asText());
    } else {
      assertThat(expected).isEqualTo("RESPONSE_SIGNATURE_INVALID");
      assertThatThrownBy(() -> verify(vector, keys()))
          .describedAs(name)
          .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
          .satisfies(e -> assertThat(((TamgaResponseSignatureException) e).errorCode())
              .isEqualTo("RESPONSE_SIGNATURE_INVALID"));
    }
  }

  @Test
  void theVectorFileIsVersionFourWithElevenCases() {
    assertThat(VECTORS.get("version").asInt()).isEqualTo(4);
    assertThat(VECTORS.get("algorithm").asText()).isEqualTo("ml-dsa-87");
    assertThat(VECTORS.get("cases")).hasSize(11);
    assertThat(MlDsaVectors.root().path("wrong_context").path("validation_responses")).hasSize(1);
  }

  static Stream<JsonNode> wrongContextResponses() {
    Stream.Builder<JsonNode> cases = Stream.builder();
    MlDsaVectors.root().get("wrong_context").get("validation_responses").forEach(cases::add);
    return cases.build();
  }

  /**
   * A response signed under another format's context passes every structural check (form, nonce,
   * digest, path, key) and fails only when the signature itself is checked.
   */
  @ParameterizedTest
  @MethodSource("wrongContextResponses")
  void wrongContextResponseFailsAtTheSignatureStep(JsonNode vector) {
    assertThatThrownBy(() -> verify(vector, keys()))
        .describedAs(vector.get("name").asText())
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("does not verify");
  }

  @Test
  void everyEnvelopeIsRecognisedAsSignedAndEveryOriginalBodyIsNot() {
    for (JsonNode vector : VECTORS.get("cases")) {
      assertThat(ResponseSignatureVerifier.isSignedEnvelope(envelopeOf(vector))).isTrue();
      assertThat(ResponseSignatureVerifier.isSignedEnvelope(
          vector.get("response").get("body").asText().getBytes(StandardCharsets.UTF_8)))
          .isFalse();
    }
    assertThat(ResponseSignatureVerifier.isSignedEnvelope(null)).isFalse();
    assertThat(ResponseSignatureVerifier.isSignedEnvelope(new byte[0])).isFalse();
    assertThat(ResponseSignatureVerifier.isSignedEnvelope("[1]".getBytes(StandardCharsets.UTF_8)))
        .isFalse();
    assertThat(ResponseSignatureVerifier.isSignedEnvelope("{".getBytes(StandardCharsets.UTF_8)))
        .isFalse();
  }

  @Test
  void keySetWithoutTheSigningKeyRejectsTheGoodCase() {
    SigningKeySet other = SigningKeySet.ofPublicKeys(VECTORS.get("other_public_key_b64").asText());

    assertThatThrownBy(() -> verify(good(), other))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("not in the trusted key set");
  }

  /**
   * Only the key the signature names is tried. Here the set holds the right key under another id
   * and the wrong key under the named one: a verifier that fell back to every key would pass.
   */
  @Test
  void misfiledServedIdsCannotPointTheNamedKidAtAnotherKey() throws IOException {
    // A fetched set that serves the vector kid for the OTHER key (and the vector key under a
    // made-up id) is the server mislabelling its keys. Ids are computed from the keys, so both
    // rows are skipped and the named key is simply not in the set.
    String kid = VECTORS.get("kid").asText();
    SigningKeySet misfiled = SigningKeySet.of(Arrays.asList(
        resource(kid, VECTORS.get("other_public_key_b64").asText(), "active"),
        resource("0123456789abcdef", VECTORS.get("public_key_b64").asText(), "active")));
    assertThat(misfiled.contains(kid)).isFalse();
    assertThat(misfiled.mismatchedKeyIds()).containsExactly(kid, "0123456789abcdef");

    assertThatThrownBy(() -> verify(good(), misfiled))
        .isExactlyInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("which is not in the trusted key set");
  }

  /**
   * Only a key whose status is exactly {@code "active"} and that has no {@code retired} time may
   * sign a live response. Files and proofs still verify under every key; a live response never
   * does under a retired, missing, unknown or differently cased status.
   */
  @ParameterizedTest
  @MethodSource("nonLiveAttributes")
  void responseSignedWithKeyThatIsNotLiveIsRefusedBeforeTheSignatureIsChecked(String attributes)
      throws IOException {
    String kid = VECTORS.get("kid").asText();
    SigningKeySet set = SigningKeySet.of(Arrays.asList(SigningKey.fromResourceNode(
        JSON.readTree("{\"type\":\"signing-keys\",\"id\":\"" + kid + "\",\"attributes\":{"
            + "\"algorithm\":\"ml_dsa_87\",\"publicKey\":\""
            + VECTORS.get("public_key_b64").asText() + "\"" + attributes + "}}"))));
    assertThat(set.contains(kid)).isTrue();

    assertThatThrownBy(() -> verify(good(), set))
        .isExactlyInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("which is not live");
  }

  static Stream<String> nonLiveAttributes() {
    return Stream.of(
        ",\"status\":\"retired\"",
        ",\"status\":\"retired\",\"retired\":\"2026-02-01T00:00:00Z\"",
        ",\"status\":\"active\",\"retired\":\"2026-02-01T00:00:00Z\"",
        ",\"status\":\"Active\"",
        ",\"status\":\"ACTIVE\"",
        ",\"status\":\"active \"",
        ",\"status\":\"\"",
        ",\"status\":\"pending\"",
        ",\"status\":null",
        ",\"status\":1",
        "");
  }

  @Test
  void pinnedKeyIsLiveAndVerifiesTheResponse() {
    assertThat(new String(verify(good(), keys()), StandardCharsets.UTF_8))
        .isEqualTo(good().get("response").get("body").asText());
  }

  @Test
  void theSameKeyServedAsActiveVerifies() throws IOException {
    String kid = VECTORS.get("kid").asText();
    SigningKeySet active = SigningKeySet.of(Arrays.asList(
        resource(kid, VECTORS.get("public_key_b64").asText(), "active")));

    assertThat(new String(verify(good(), active), StandardCharsets.UTF_8))
        .isEqualTo(good().get("response").get("body").asText());
  }

  private static SigningKey resource(String id, String publicKey, String status)
      throws IOException {
    return SigningKey.fromResourceNode(JSON.readTree("{\"type\":\"signing-keys\",\"id\":\"" + id
        + "\",\"attributes\":{\"algorithm\":\"ml_dsa_87\",\"publicKey\":\"" + publicKey
        + "\",\"status\":\"" + status + "\"}}"));
  }

  @Test
  void signatureInputThatIsNotTheStrictCanonicalFormIsRejected() {
    String input = signedMember("signature_input");

    for (String relaxed : new String[] {
        input.replace("alg=\"ml-dsa-87\"", "alg=\"ml-dsa-87\";tag=\"x\""),
        input + " ", " " + input, input + "\n", input.replace("sig1=", "sig2="),
        input.replace(";nonce=", "; nonce="), input + "\r\n", "\n" + input}) {
      assertInvalidAt(withSigned("signature_input", relaxed), INPUT_STEP);
    }
  }

  /** {@code \d} would also match non-ASCII digits; the grammar is {@code [0-9]} only. */
  @Test
  void createdValueWithNonAsciiDigitsIsRejected() {
    String input = signedMember("signature_input");
    String arabicIndic = input.replaceFirst("created=[0-9]", "created=١");

    assertThat(arabicIndic).isNotEqualTo(input);
    assertInvalidAt(withSigned("signature_input", arabicIndic), INPUT_STEP);
  }

  /** A trailing newline would pass a find()/lookingAt() check, or a pattern ending in {@code $}. */
  @Test
  void signatureInputWithTrailingNewlineIsRefusedByTheFormCheck() {
    assertInvalidAt(withSigned("signature_input", signedMember("signature_input") + "\n"),
        INPUT_STEP);
  }

  /** {@code created} is at most 12 digits; a 13th is refused before anything is parsed. */
  @Test
  void createdValueOfThirteenDigitsIsRefusedByTheFormCheck() {
    String input = signedMember("signature_input");
    String thirteen = input.replaceFirst("created=[0-9]+", "created=1234567890123");
    String twelve = input.replaceFirst("created=[0-9]+", "created=123456789012");

    assertThat(thirteen).isNotEqualTo(input);
    assertInvalidAt(withSigned("signature_input", thirteen), INPUT_STEP);
    // Twelve digits pass the form and are only refused later, by the signature itself.
    assertInvalidAt(withSigned("signature_input", twelve), "the signature does not verify");
  }

  @Test
  void signatureWithTrailingNewlineIsRefusedByTheFormCheck() {
    assertInvalidAt(withSigned("signature", signedMember("signature") + "\n"),
        "signature is not the expected form");
  }

  @Test
  void keyIdOutsideTheLowerCaseHexGrammarIsRefusedByTheFormCheck() {
    String input = signedMember("signature_input");
    String upper = input.replaceFirst("keyid=\"([0-9a-f]{16})\"",
        "keyid=\"" + VECTORS.get("kid").asText().toUpperCase(Locale.ROOT) + "\"");

    assertThat(upper).isNotEqualTo(input);
    assertInvalidAt(withSigned("signature_input", upper), INPUT_STEP);
  }

  @Test
  void onlyAnObjectWithMetaSignedIsRecognisedAsAnEnvelope() {
    for (String body : new String[] {"[1]", "\"meta\"", "{\"meta\":1}", "{\"meta\":{}}",
        "not json"}) {
      assertThat(ResponseSignatureVerifier.isSignedEnvelope(body.getBytes(StandardCharsets.UTF_8)))
          .as(body).isFalse();
    }
    assertThat(ResponseSignatureVerifier.isSignedEnvelope(null)).isFalse();
  }

  @Test
  void envelopeThatIsNotExactlyMetaSignedIsRefusedByTheShapeCheck() {
    String signed = "{\"body\":\"e30=\",\"content_digest\":\"x\",\"signature_input\":\"x\","
        + "\"signature\":\"x\"}";
    String[][] cases = {
        {"{\"other\":{\"signed\":" + signed + "}}", "not exactly"},
        {"{\"meta\":{\"signed\":" + signed + "},\"data\":{}}", "not exactly"},
        {"{\"meta\":{\"unsigned\":" + signed + "}}", "not exactly"},
        {"{\"meta\":{\"signed\":\"x\"}}", "four strings"},
        {"{\"meta\":{\"signed\":" + signed.replace("}", ",\"extra\":\"x\"}") + "}}",
            "four strings"},
        {"{\"meta\":{\"signed\":" + signed.replace("\"signature\":\"x\"",
            "\"signature\":1") + "}}", "meta.signed.signature is missing or not a string"}};

    for (String[] c : cases) {
      assertThatThrownBy(() -> verify(good(), keys(), c[0].getBytes(StandardCharsets.UTF_8)))
          .as(c[0])
          .isExactlyInstanceOf(TamgaResponseSignatureException.InvalidException.class)
          .hasMessageContaining(c[1]);
    }
  }

  @Test
  void bodyOutsideTheStandardPaddedBase64AlphabetIsRefused() {
    for (String body : new String[] {"ab-c", "ab_c", "Y===", "YQ", "Y Q="}) {
      assertInvalidAt(withSigned("body", body), "meta.signed.body is not padded standard base64");
    }
    // One and two pad characters are both standard: these pass the form and fail only later.
    for (String body : new String[] {"YQ==", "YWI=", "YWJj"}) {
      assertInvalidAt(withSigned("body", body), "content_digest does not match the body");
    }
  }

  @Test
  void missingMethodIsRefusedLikePathWithoutV1() {
    JsonNode good = good();

    assertThatThrownBy(() -> ResponseSignatureVerifier.verify(keys(), null,
        good.get("request").get("path").asText(), requestBody(good), nonceOf(good), 200,
        envelopeOf(good)))
        .isExactlyInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("the request path has no /v1/ segment");
  }

  /** The old and every unlisted algorithm name is refused whatever the signature says. */
  @Test
  void anyAlgorithmOtherThanMlDsa87IsRefused() {
    String input = signedMember("signature_input");

    for (String alg : new String[] {"ecdsa-p384-sha384", "ed25519", "ecdsa-p256-sha256",
        "rsa-pss-sha512", "ML-DSA-87", "ml-dsa-65", "ml-dsa-87-v2", ""}) {
      assertInvalidAt(withSigned("signature_input",
          input.replace("alg=\"ml-dsa-87\"", "alg=\"" + alg + "\"")), INPUT_STEP);
    }
  }

  @Test
  void proxyThatPrefixesThePathStillMatchesBecauseOnlyFromV1OnIsSigned() {
    JsonNode good = good();

    assertThatCode(() -> ResponseSignatureVerifier.verify(keys(), "POST",
        "/tamga-proxy" + good.get("request").get("path").asText(), requestBody(good),
        nonceOf(good), 200, envelopeOf(good)))
        .doesNotThrowAnyException();
  }

  @Test
  void nonceIs32UnpaddedBase64UrlCharactersAndFreshEveryTime() {
    String first = ResponseSignatureVerifier.newNonce();
    String second = ResponseSignatureVerifier.newNonce();

    assertThat(first).matches("[A-Za-z0-9_-]{32}");
    assertThat(first).isNotEqualTo(second);
    assertThat(ResponseSignatureVerifier.acceptSignatureValue(first))
        .isEqualTo("algorithm=\"ml-dsa-87\"; nonce=\"" + first + "\"");
  }

  /** A body digest in the sha-256 form is not the sha-512 the server signs. */
  @Test
  void sha256ContentDigestIsRefused() throws Exception {
    byte[] body = good().get("response").get("body").asText().getBytes(StandardCharsets.UTF_8);
    String sha256 = "sha-256=:" + java.util.Base64.getEncoder().encodeToString(
        java.security.MessageDigest.getInstance("SHA-256").digest(body)) + ":";

    assertInvalidAt(withSigned("content_digest", sha256), "content_digest does not match the body");
  }

  @Test
  void theDigestIsTheStandardBase64Sha512Form() {
    byte[] body = good().get("response").get("body").asText().getBytes(StandardCharsets.UTF_8);

    assertThat(ResponseSignatureVerifier.sha512Digest(body))
        .isEqualTo(signedMember("content_digest"));
  }
}
