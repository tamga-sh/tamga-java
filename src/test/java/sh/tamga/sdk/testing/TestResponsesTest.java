package sh.tamga.sdk.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.ResponseSignatureVerifier;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaResponseSignatureException;

class TestResponsesTest {

  private static final String PATH =
      "/v1/accounts/01936f3e-0000-7000-8000-00000000a001/licenses/actions/validate-key";
  private static final byte[] REQUEST_BODY =
      "{\"key\":\"TAMGA-TEST-LICENSE-KEY\"}".getBytes(StandardCharsets.UTF_8);

  private final TestSigningKey signer = TestSigningKey.generate();
  private final SigningKeySet keys = TestKeySets.active(signer);
  private final String nonce = ResponseSignatureVerifier.newNonce();
  private final long now = Instant.now().getEpochSecond();
  private final byte[] body = TestResponses.validBody(Instant.ofEpochSecond(now));

  @Test
  void signedEnvelopeVerifiesAndReturnsTheInnerBody() {
    byte[] envelope = TestResponses.signedEnvelope(signer, "POST", PATH, REQUEST_BODY, nonce, 200,
        body, now);

    assertThat(ResponseSignatureVerifier.isSignedEnvelope(envelope)).isTrue();
    assertThat(ResponseSignatureVerifier.verify(keys, "POST", PATH, REQUEST_BODY, nonce, 200,
        envelope)).isEqualTo(body);
  }

  @Test
  void requestWithoutBodyUsesTheUnboundForm() {
    byte[] none = TestResponses.signedEnvelope(signer, "GET", PATH, null, nonce, 200, body, now);
    byte[] empty = TestResponses.signedEnvelope(signer, "get", PATH, new byte[0], nonce, 200,
        body, now);

    assertThat(ResponseSignatureVerifier.verify(keys, "GET", PATH, null, nonce, 200, none))
        .isEqualTo(body);
    assertThat(ResponseSignatureVerifier.verify(keys, "GET", PATH, null, nonce, 200, empty))
        .isEqualTo(body);
  }

  @Test
  void onlyThePartFromV1OnIsSigned() {
    byte[] envelope = TestResponses.signedEnvelope(signer, "POST", "https://api.example.test" + PATH,
        REQUEST_BODY, nonce, 200, body, now);

    assertThat(ResponseSignatureVerifier.verify(keys, "POST", PATH, REQUEST_BODY, nonce, 200,
        envelope)).isEqualTo(body);
  }

  @Test
  void theVerifierRefusesAnythingTheEnvelopeIsNotBoundTo() {
    byte[] envelope = TestResponses.signedEnvelope(signer, "POST", PATH, REQUEST_BODY, nonce, 200,
        body, now);

    assertInvalid(() -> ResponseSignatureVerifier.verify(keys, "POST", PATH, REQUEST_BODY,
        ResponseSignatureVerifier.newNonce(), 200, envelope));
    assertInvalid(() -> ResponseSignatureVerifier.verify(keys, "POST", PATH, REQUEST_BODY, nonce,
        201, envelope));
    assertInvalid(() -> ResponseSignatureVerifier.verify(keys, "PUT", PATH, REQUEST_BODY, nonce,
        200, envelope));
    assertInvalid(() -> ResponseSignatureVerifier.verify(keys, "POST", "/v1/other", REQUEST_BODY,
        nonce, 200, envelope));
    byte[] otherBody = "{\"key\":\"another\"}".getBytes(StandardCharsets.UTF_8);
    assertInvalid(() -> ResponseSignatureVerifier.verify(keys, "POST", PATH, otherBody, nonce, 200,
        envelope));
    assertInvalid(() -> ResponseSignatureVerifier.verify(keys, "POST", PATH, null, nonce, 200,
        envelope));
  }

  @Test
  void tamperedEnvelopeIsRefused() {
    byte[] envelope = TestResponses.signedEnvelope(signer, "POST", PATH, REQUEST_BODY, nonce, 200,
        body, now);
    String text = new String(envelope, StandardCharsets.UTF_8);
    // Flip one character of the base64 body: the digest no longer matches.
    int at = text.indexOf("\"body\":\"") + "\"body\":\"".length() + 4;
    char c = text.charAt(at);
    byte[] tampered = (text.substring(0, at) + (c == 'A' ? 'B' : 'A') + text.substring(at + 1))
        .getBytes(StandardCharsets.UTF_8);

    assertInvalid(() -> ResponseSignatureVerifier.verify(keys, "POST", PATH, REQUEST_BODY, nonce,
        200, tampered));
  }

  @Test
  void responseSignedUnderAnotherContextOrByAnotherKeyIsRefused() {
    for (MlDsa87.Context wrong : new MlDsa87.Context[] {MlDsa87.Context.LICENSE_FILE,
        MlDsa87.Context.MACHINE_FILE, MlDsa87.Context.OFFLINE_PROOF}) {
      byte[] envelope = TestResponses.signedEnvelope(signer, wrong.bytes(), "POST", PATH,
          REQUEST_BODY, nonce, 200, body, now);

      assertInvalid(() -> ResponseSignatureVerifier.verify(keys, "POST", PATH, REQUEST_BODY,
          nonce, 200, envelope));
    }
    byte[] emptyContext = TestResponses.signedEnvelope(signer, new byte[0], "POST", PATH,
        REQUEST_BODY, nonce, 200, body, now);
    byte[] otherKey = TestResponses.signedEnvelope(TestSigningKey.generate(), "POST", PATH,
        REQUEST_BODY, nonce, 200, body, now);

    assertInvalid(() -> ResponseSignatureVerifier.verify(keys, "POST", PATH, REQUEST_BODY, nonce,
        200, emptyContext));
    assertInvalid(() -> ResponseSignatureVerifier.verify(keys, "POST", PATH, REQUEST_BODY, nonce,
        200, otherKey));
  }

  @Test
  void signatureTooFarFromTheBodysTimestampIsRefused() {
    byte[] envelope = TestResponses.signedEnvelope(signer, "POST", PATH, REQUEST_BODY, nonce, 200,
        body, now + 120);

    assertInvalid(() -> ResponseSignatureVerifier.verify(keys, "POST", PATH, REQUEST_BODY, nonce,
        200, envelope));
  }

  @Test
  void retiredKeyDoesNotVerifyLiveResponse() {
    TestSigningKey current = TestSigningKey.generate();
    SigningKeySet rotated = TestKeySets.withRetired(current, signer);
    byte[] envelope = TestResponses.signedEnvelope(signer, "POST", PATH, REQUEST_BODY, nonce, 200,
        body, now);

    assertInvalid(() -> ResponseSignatureVerifier.verify(rotated, "POST", PATH, REQUEST_BODY,
        nonce, 200, envelope));
    byte[] fresh = TestResponses.signedEnvelope(current, "POST", PATH, REQUEST_BODY, nonce, 200,
        body, now);
    assertThat(ResponseSignatureVerifier.verify(rotated, "POST", PATH, REQUEST_BODY, nonce, 200,
        fresh)).isEqualTo(body);
  }

  @Test
  void malformedNonceOrPathIsRefusedWhenBuilding() {
    assertThatThrownBy(() -> TestResponses.signedEnvelope(signer, "POST", PATH, null, "short", 200,
        body, now)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> TestResponses.signedEnvelope(signer, "POST", PATH, null, null, 200,
        body, now)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> TestResponses.signedEnvelope(signer, "POST", "/other", null, nonce,
        200, body, now)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> TestResponses.signedEnvelope(signer, "POST", null, null, nonce, 200,
        body, now)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> TestResponses.signedEnvelope(signer, null, PATH, null, nonce, 200,
        body, now)).isInstanceOf(IllegalArgumentException.class);
  }

  private static void assertInvalid(org.assertj.core.api.ThrowableAssert.ThrowingCallable call) {
    assertThatThrownBy(call)
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }
}
