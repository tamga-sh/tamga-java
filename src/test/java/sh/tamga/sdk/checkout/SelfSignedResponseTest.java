package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.error.TamgaResponseSignatureException;
import sh.tamga.sdk.support.OfflineFiles;

/**
 * Responses signed by a key the test owns, so the body checks that sit behind a good signature are
 * reachable: a signature proves the server wrote the body, not that the body is usable.
 */
class SelfSignedResponseTest {

  private static final String NONCE = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  private static final String PATH = "/v1/accounts/acct/licenses/actions/validate-key";
  private static final long CREATED = 1_764_460_800L;

  private final Ed25519PrivateKeyParameters signer = OfflineFiles.newSigningKey();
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
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    String digest = ResponseSignatureVerifier.sha256Digest(bytes);
    String covered = requestBody == null ? ""
        : " \"content-digest\";req";
    String params = "(\"@status\" \"content-digest\" \"@method\";req \"@path\";req"
        + covered + ");created=" + CREATED + ";keyid=\"" + keyId + "\";alg=\"ed25519\";nonce=\""
        + NONCE + "\"";
    String base = "\"@status\": 200\n\"content-digest\": " + digest + "\n\"@method\";req: POST\n"
        + "\"@path\";req: " + PATH + "\n"
        + (requestBody == null ? ""
            : "\"content-digest\";req: " + ResponseSignatureVerifier.sha256Digest(requestBody)
                + "\n")
        + "\"@signature-params\": " + params;
    Ed25519Signer ed = new Ed25519Signer();
    ed.init(true, signer);
    byte[] message = base.getBytes(StandardCharsets.UTF_8);
    ed.update(message, 0, message.length);
    String signature = "sig1=:" + Base64.getEncoder().encodeToString(ed.generateSignature()) + ":";

    ResponseSignatureVerifier.verify(trusted, "post", PATH, requestBody, NONCE, 200, digest,
        "sig1=" + params, signature, bytes);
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

  @Test
  void keyIdNotInTheSetIsStillTriedAgainstEveryKey() {
    // The response names a kid this set does not hold; the signature is good under the one key it
    // does hold, so it verifies -- the kid only orders the search.
    assertThatCode(() -> verifySigned("{\"meta\":{\"ts\":\"2025-11-30T00:00:00Z\"}}", null,
        "0123456789abcdef")).doesNotThrowAnyException();
  }

  @Test
  void signatureThatIsNotValidBase64IsRefused() {
    assertThatThrownBy(() -> ResponseSignatureVerifier.verify(keys, "POST", PATH, null, NONCE, 200,
        ResponseSignatureVerifier.sha256Digest(new byte[] {1}),
        "sig1=(\"@status\" \"content-digest\" \"@method\";req \"@path\";req);created=1;"
            + "keyid=\"0123456789abcdef\";alg=\"ed25519\";nonce=\"" + NONCE + "\"",
        "sig1=:A==:", new byte[] {1}))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("base64");
  }

  @Test
  void namedKeyThatDoesNotVerifyFallsBackToTheOtherKeysInTheSet() {
    Ed25519PrivateKeyParameters other = OfflineFiles.newSigningKey();
    SigningKeySet both = OfflineFiles.keySetOf(other, signer);
    String otherKeyId = both.keyIds().get(0);

    // The signature is the signer's, but the response names the other key's id.
    assertThatCode(() -> verifySignedWith(both,
        "{\"meta\":{\"ts\":\"2025-11-30T00:00:00Z\"}}", otherKeyId))
        .doesNotThrowAnyException();
  }
}
