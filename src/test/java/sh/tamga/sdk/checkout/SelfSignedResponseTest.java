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
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    String digest = ResponseSignatureVerifier.sha256Digest(bytes);
    String keyId = keys.keyIds().get(0);
    String params = "(\"@status\" \"content-digest\" \"@method\";req \"@path\";req);created="
        + CREATED + ";keyid=\"" + keyId + "\";alg=\"ed25519\";nonce=\"" + NONCE + "\"";
    String base = "\"@status\": 200\n\"content-digest\": " + digest + "\n\"@method\";req: POST\n"
        + "\"@path\";req: " + PATH + "\n\"@signature-params\": " + params;
    Ed25519Signer ed = new Ed25519Signer();
    ed.init(true, signer);
    byte[] message = base.getBytes(StandardCharsets.UTF_8);
    ed.update(message, 0, message.length);
    String signature = "sig1=:" + Base64.getEncoder().encodeToString(ed.generateSignature()) + ":";

    ResponseSignatureVerifier.verify(keys, "post", PATH, NONCE, 200, digest, "sig1=" + params,
        signature, bytes);
  }

  @Test
  void aNestedTimestampWithinSixtySecondsVerifies() {
    assertThatCode(() -> verifySigned("{\"meta\":{\"ts\":\"2025-11-30T00:00:30Z\"}}"))
        .doesNotThrowAnyException();
  }

  @Test
  void aFlatQuickValidateTimestampVerifies() {
    assertThatCode(() -> verifySigned("{\"ts\":\"2025-11-30T00:00:00Z\",\"valid\":true}"))
        .doesNotThrowAnyException();
  }

  @Test
  void aTimestampMoreThanSixtySecondsFromTheSignedTimeIsRefused() {
    assertThatThrownBy(() -> verifySigned("{\"meta\":{\"ts\":\"2025-11-30T00:01:01Z\"}}"))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("too far");
  }

  @Test
  void aSignedBodyThatIsNotJsonIsRefused() {
    assertThatThrownBy(() -> verifySigned("not json"))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("not valid JSON");
  }

  @Test
  void aSignedBodyWithoutATimestampIsRefused() {
    assertThatThrownBy(() -> verifySigned("{\"meta\":{}}"))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("no timestamp");
  }

  @Test
  void aSignedBodyWithAnUnreadableTimestampIsRefused() {
    assertThatThrownBy(() -> verifySigned("{\"meta\":{\"ts\":\"yesterday\"}}"))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class)
        .hasMessageContaining("unreadable");
  }

  @Test
  void anEmptyBodyIsRefused() {
    assertThatThrownBy(() -> verifySigned(""))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }
}
