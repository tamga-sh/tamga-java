package sh.tamga.sdk.testing;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import sh.tamga.sdk.crypto.MlDsa87;

/**
 * <b>Test-only.</b> Builds signed validation responses the way the server answers a request that
 * sent {@code Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="..."}: a 2xx body of
 * {@code {"meta":{"signed":{"body","content_digest","signature_input","signature"}}}}, where
 * {@code body} is the real response body in padded standard base64 and the signature covers an
 * RFC 9421 style signature base under the context {@code tamga/validation-response/v1}.
 *
 * <p>The envelope binds the status, the body's SHA-512, the request's method and its path from
 * {@code /v1/} on and, when the request had a body, that body's SHA-512 too. The signature is
 * made, and so verified, by a key that is <em>live</em> in the verifying key set: a response
 * names the active key.
 */
public final class TestResponses {

  private static final Pattern NONCE = Pattern.compile("[A-Za-z0-9_-]{16,64}");
  private static final String PATH_ANCHOR = "/v1/";

  private TestResponses() {
  }

  /**
   * A body for a successful validation: {@code {"meta":{"ts","valid":true,"code":"VALID"}}}, with
   * the timestamp the verifier compares against the signature's creation time.
   *
   * @param timestamp rendered as an ISO-8601 UTC instant.
   */
  public static byte[] validBody(Instant timestamp) {
    Map<String, Object> meta = new LinkedHashMap<>();
    meta.put("ts", timestamp.toString());
    meta.put("valid", true);
    meta.put("code", "VALID");
    Map<String, Object> root = new LinkedHashMap<>();
    root.put("meta", meta);
    return TestPayloads.toJson(root);
  }

  /**
   * Signs {@code body} as the response to the request described by the other arguments and
   * returns the envelope the server would send in its place.
   *
   * @param method the request's HTTP method.
   * @param requestPath the request's path; the part from {@code /v1/} on is signed.
   * @param requestBody the request's body, or {@code null}/empty when it had none.
   * @param nonce the nonce the request sent: 16 to 64 characters of {@code [A-Za-z0-9_-]}.
   * @param status the response status code.
   * @param body the response body to sign. It carries {@code meta.ts}, which must be within 60
   *     seconds of {@code createdUnixSeconds} for the verifier to accept it.
   * @param createdUnixSeconds the signature's creation time.
   * @throws IllegalArgumentException if the nonce or the path is not one the format allows.
   */
  public static byte[] signedEnvelope(TestSigningKey signer, String method, String requestPath,
      byte[] requestBody, String nonce, int status, byte[] body, long createdUnixSeconds) {
    return signedEnvelope(signer, MlDsa87.Context.VALIDATION_RESPONSE.bytes(), method,
        requestPath, requestBody, nonce, status, body, createdUnixSeconds);
  }

  /** The context-taking core: the negative tests sign under a context the format never uses. */
  static byte[] signedEnvelope(TestSigningKey signer, byte[] context, String method,
      String requestPath, byte[] requestBody, String nonce, int status, byte[] body,
      long createdUnixSeconds) {
    if (nonce == null || !NONCE.matcher(nonce).matches()) {
      throw new IllegalArgumentException("The nonce must match [A-Za-z0-9_-]{16,64}.");
    }
    int anchor = requestPath == null ? -1 : requestPath.indexOf(PATH_ANCHOR);
    if (anchor < 0 || method == null) {
      throw new IllegalArgumentException(
          "A method and a request path containing /v1/ are required.");
    }
    boolean bound = requestBody != null && requestBody.length > 0;
    String contentDigest = sha512Digest(body);
    String params = "(\"@status\" \"content-digest\" \"@method\";req \"@path\";req"
        + (bound ? " \"content-digest\";req" : "") + ");created=" + createdUnixSeconds
        + ";keyid=\"" + signer.keyId() + "\";alg=\"ml-dsa-87\";nonce=\"" + nonce + "\"";
    String base = "\"@status\": " + status + "\n"
        + "\"content-digest\": " + contentDigest + "\n"
        + "\"@method\";req: " + method.toUpperCase(Locale.ROOT) + "\n"
        + "\"@path\";req: " + requestPath.substring(anchor) + "\n"
        + (bound ? "\"content-digest\";req: " + sha512Digest(requestBody) + "\n" : "")
        + "\"@signature-params\": " + params;
    byte[] signature = signer.signWithRawContext(base.getBytes(StandardCharsets.UTF_8), context);

    Map<String, Object> signed = new LinkedHashMap<>();
    signed.put("body", Base64.getEncoder().encodeToString(body));
    signed.put("content_digest", contentDigest);
    signed.put("signature_input", "sig1=" + params);
    signed.put("signature", "sig1=:" + Base64.getEncoder().encodeToString(signature) + ":");
    Map<String, Object> meta = new LinkedHashMap<>();
    meta.put("signed", signed);
    Map<String, Object> root = new LinkedHashMap<>();
    root.put("meta", meta);
    return TestPayloads.toJson(root);
  }

  private static String sha512Digest(byte[] bytes) {
    try {
      return "sha-512=:"
          + Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-512").digest(bytes))
          + ":";
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-512 is unavailable on this JVM.", e);
    }
  }
}
