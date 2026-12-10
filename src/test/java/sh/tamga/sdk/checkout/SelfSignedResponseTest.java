package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaResponseSignatureException;
import sh.tamga.sdk.support.MlDsaKey;
import sh.tamga.sdk.support.OfflineFiles;

/**
 * Responses signed by a key the test owns, so the body checks that sit behind a good signature are
 * reachable: a signature proves the server wrote the body, not that the body is usable.
 */
class SelfSignedResponseTest {

  private static final String NONCE = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  private static final String PATH = "/v1/accounts/acct/licenses/actions/validate-key";
  private static final long CREATED = 1_764_460_800L;
  private static final ObjectMapper JSON = new ObjectMapper();

  private final MlDsaKey signer = OfflineFiles.newSigningKey();
  private final SigningKeySet keys = OfflineFiles.keySetOf(signer);

  private void verifySigned(String body) {
    verifySigned(body, null);
  }

  /** Signs {@code body}; with a request body the five-component form covers its digest too. */
  private void verifySigned(String body, byte[] requestBody) {
    verifySigned(body, requestBody, keys.keyIds().get(0));
  }

  private void verifySigned(String body, byte[] requestBody, String keyId) {
    verifySignedWith(keys, body, requestBody, keyId);
  }

  private void verifySignedWith(SigningKeySet trusted, String body, String keyId) {
    verifySignedWith(trusted, body, null, keyId);
  }

  private void verifySignedWith(SigningKeySet trusted, String body, byte[] requestBody,
      String keyId) {
    ResponseSignatureVerifier.verify(trusted, "post", PATH, requestBody, NONCE, 200,
        envelope(body, requestBody, keyId, MlDsa87.Context.VALIDATION_RESPONSE));
  }

  /** Signs {@code body} the way the server does and wraps it in a {@code meta.signed} envelope. */
  private byte[] envelope(String body, byte[] requestBody, String keyId,
      MlDsa87.Context context) {
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    String digest = ResponseSignatureVerifier.sha512Digest(bytes);
    String covered = requestBody == null ? "" : " \"content-digest\";req";
    String params = "(\"@status\" \"content-digest\" \"@method\";req \"@path\";req"
        + covered + ");created=" + CREATED + ";keyid=\"" + keyId + "\";alg=\"ml-dsa-87\";nonce=\""
        + NONCE + "\"";
    String base = "\"@status\": 200\n\"content-digest\": " + digest + "\n\"@method\";req: POST\n"
        + "\"@path\";req: " + PATH + "\n"
        + (requestBody == null ? ""
            : "\"content-digest\";req: " + ResponseSignatureVerifier.sha512Digest(requestBody)
                + "\n")
        + "\"@signature-params\": " + params;
    ObjectNode signed = JSON.createObjectNode()
        .put("body", Base64.getEncoder().encodeToString(bytes))
        .put("content_digest", digest)
        .put("signature_input", "sig1=" + params)
        .put("signature", "sig1=:" + signer.signBase64(base, context) + ":");
    ObjectNode envelope = JSON.createObjectNode();
    envelope.putObject("meta").set("signed", signed);
    try {
      return JSON.writeValueAsBytes(envelope);
    } catch (JsonProcessingException e) {
      throw new IllegalStateException(e);
    }
  }

  @Test
  void nestedTimestampWithinSixtySecondsVerifies() {
    assertThatCode(() -> verifySigned("{\"meta\":{\"ts\":\"2025-11-30T00:00:30Z\"}}"))
        .doesNotThrowAnyException();
  }

  @Test
  void flatQuickValidateTimestampVerifies() {
    assertThatCode(() -> verifySigned("{\"ts\":\"2025-11-30T00:00:00Z\",\"valid\":true}"))
        .doesNotThrowAnyException();
  }

  @Test
  void timestampMoreThanSixtySecondsFromTheSignedTimeIsRefused() {
    assertThatThrownBy(() -> verifySigned("{\"meta\":{\"ts\":\"2025-11-30T00:01:01Z\"}}"))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("too far");
  }

  @Test
  void signedBodyThatIsNotJsonIsRefused() {
    assertThatThrownBy(() -> verifySigned("not json"))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("not valid JSON");
  }

  @Test
  void signedBodyWithoutTimestampIsRefused() {
    assertThatThrownBy(() -> verifySigned("{\"meta\":{}}"))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("no timestamp");
  }

  @Test
  void signedBodyWithAnUnreadableTimestampIsRefused() {
    assertThatThrownBy(() -> verifySigned("{\"meta\":{\"ts\":\"yesterday\"}}"))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("unreadable");
  }

  @Test
  void anEmptyBodyIsRefused() {
    assertThatThrownBy(() -> verifySigned(""))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }

  @Test
  void bodyBoundReplyVerifiesWhenTheRequestBodyIsTheOneSent() {
    byte[] sent = "{\"key\":\"K\"}".getBytes(StandardCharsets.UTF_8);

    assertThatCode(() -> verifySigned("{\"meta\":{\"ts\":\"2025-11-30T00:00:00Z\"}}", sent))
        .doesNotThrowAnyException();
  }

  /**
   * The response names a kid this set does not hold. The signature is good under the one key it
   * does hold, and it is still refused: only the named key is ever tried.
   */
  @Test
  void keyIdNotInTheSetIsRefusedEvenWhenAnotherKeyWouldVerify() {
    assertThatThrownBy(() -> verifySigned("{\"meta\":{\"ts\":\"2025-11-30T00:00:00Z\"}}", null,
        "0123456789abcdef"))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("not in the trusted key set");
  }

  /** Naming another key in the set does not make the search fall through to the real signer. */
  @Test
  void namedKeyThatDoesNotVerifyDoesNotFallBackToTheOtherKeysInTheSet() {
    MlDsaKey other = OfflineFiles.newSigningKey();
    SigningKeySet both = OfflineFiles.keySetOf(other, signer);
    String otherKeyId = both.keyIds().get(0);

    assertThatThrownBy(() -> verifySignedWith(both,
        "{\"meta\":{\"ts\":\"2025-11-30T00:00:00Z\"}}", otherKeyId))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("does not verify");
  }

  /** The same signature under any other FIPS 204 context is refused. */
  @Test
  void responseSignedUnderAnotherContextIsRefused() {
    String body = "{\"meta\":{\"ts\":\"2025-11-30T00:00:00Z\"}}";
    for (MlDsa87.Context context : new MlDsa87.Context[] {MlDsa87.Context.LICENSE_FILE,
        MlDsa87.Context.MACHINE_FILE, MlDsa87.Context.OFFLINE_PROOF}) {
      byte[] envelope = envelope(body, null, keys.keyIds().get(0), context);

      assertThatThrownBy(() -> ResponseSignatureVerifier.verify(keys, "POST", PATH, null, NONCE,
          200, envelope)).describedAs(context.value())
          .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
    }
  }

  @Test
  void theReturnedBytesAreTheSignedBodyExactly() {
    String body = "{\"ts\":\"2025-11-30T00:00:00Z\",\"valid\":true}";

    byte[] inner = ResponseSignatureVerifier.verify(keys, "POST", PATH, null, NONCE, 200,
        envelope(body, null, keys.keyIds().get(0), MlDsa87.Context.VALIDATION_RESPONSE));

    org.assertj.core.api.Assertions.assertThat(new String(inner, StandardCharsets.UTF_8))
        .isEqualTo(body);
  }
}
