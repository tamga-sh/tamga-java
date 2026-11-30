package sh.tamga.sdk.checkout;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import sh.tamga.sdk.crypto.Ed25519;
import sh.tamga.sdk.error.TamgaResponseSignatureException;
import sh.tamga.sdk.model.TamgaJsonMapper;

/**
 * Verifies the signature on a validation response (an RFC 9421 subset, Ed25519 only).
 *
 * <p>A client opts in by sending {@code Tamga-Accept-Signature} with a fresh nonce; the server
 * answers with {@code Content-Digest}, {@code Signature-Input} and {@code Signature}. Nothing here
 * reads the local clock: freshness is the distance between the signed {@code created} and the
 * {@code ts} inside the (digest-covered) body, so a stale replay of an authentic response fails
 * only through its nonce, which the signature binds.
 *
 * <p>Most applications never call this directly -- configure {@code
 * TamgaClient.Builder#responseSigning}. It is public so the vectors in this repository's tests, and
 * a caller holding a raw response, can exercise it.
 */
public final class ResponseSignatureVerifier {

  /** The request header that asks the server to sign its answer. */
  public static final String ACCEPT_SIGNATURE_HEADER = "Tamga-Accept-Signature";

  private static final int NONCE_BYTES = 24;
  private static final long MAX_CREATED_SKEW_SECONDS = 60L;
  private static final int SIGNATURE_LENGTH = 64;
  private static final String PATH_ANCHOR = "/v1/";

  /** The reply to a request that carried no body (quick-validate): four covered components. */
  private static final Pattern SIGNATURE_INPUT_NO_BODY = Pattern.compile(
      "^sig1=\\(\"@status\" \"content-digest\" \"@method\";req \"@path\";req\\);"
          + "created=(\\d{1,12});keyid=\"([0-9a-f]{16})\";alg=\"ed25519\";"
          + "nonce=\"([A-Za-z0-9_-]{16,64})\"$");
  /** The reply to a request that carried a body: the request body's digest is covered too. */
  private static final Pattern SIGNATURE_INPUT_WITH_BODY = Pattern.compile(
      "^sig1=\\(\"@status\" \"content-digest\" \"@method\";req \"@path\";req "
          + "\"content-digest\";req\\);"
          + "created=(\\d{1,12});keyid=\"([0-9a-f]{16})\";alg=\"ed25519\";"
          + "nonce=\"([A-Za-z0-9_-]{16,64})\"$");
  private static final Pattern SIGNATURE = Pattern.compile("^sig1=:([A-Za-z0-9+/]+={0,2}):$");

  private static final SecureRandom RANDOM = new SecureRandom();

  private ResponseSignatureVerifier() {
  }

  /** Returns a fresh nonce: 24 CSPRNG bytes as unpadded base64url (32 characters). */
  public static String newNonce() {
    byte[] bytes = new byte[NONCE_BYTES];
    RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  /** Returns the {@code Tamga-Accept-Signature} header value that carries {@code nonce}. */
  public static String acceptSignatureValue(String nonce) {
    return "algorithm=\"ed25519\"; nonce=\"" + nonce + "\"";
  }

  /**
   * Reports whether a response carries any signature header at all. {@code Content-Digest} alone
   * does not count: it is not a signature and other layers add it.
   */
  public static boolean isSigned(String signatureInput, String signature) {
    return signatureInput != null || signature != null;
  }

  /**
   * Verifies a signed response against {@code keys}, throwing on any failure.
   *
   * @param method the request method
   * @param requestPath the path the client actually requested, without query string; only the part
   *     from the first {@code /v1/} on is used, so a reverse proxy that prefixes a path still
   *     matches
   * @param requestBody the exact bytes the client sent as the request body, or {@code null} /
   *     empty when it sent none. This decides which {@code Signature-Input} form is acceptable --
   *     five components with a body, four without -- and supplies the request digest the
   *     signature must cover. It is never read from the response.
   * @param nonce the nonce this request sent
   * @param status the response status code
   * @param contentDigest the {@code Content-Digest} header, or {@code null}
   * @param signatureInput the {@code Signature-Input} header, or {@code null}
   * @param signature the {@code Signature} header, or {@code null}
   * @param body the raw response body bytes
   * @throws TamgaResponseSignatureException.InvalidException on any failure
   */
  @SuppressWarnings("checkstyle:ParameterNumber")
  public static void verify(SigningKeySet keys, String method, String requestPath,
      byte[] requestBody, String nonce, int status, String contentDigest, String signatureInput,
      String signature, byte[] body) {
    if (signatureInput == null || signature == null || contentDigest == null) {
      throw new TamgaResponseSignatureException.InvalidException(
          "a signature header is missing");
    }
    boolean boundToRequestBody = requestBody != null && requestBody.length > 0;
    Matcher input = (boundToRequestBody ? SIGNATURE_INPUT_WITH_BODY : SIGNATURE_INPUT_NO_BODY)
        .matcher(signatureInput);
    if (!input.matches()) {
      throw new TamgaResponseSignatureException.InvalidException(
          "Signature-Input is not the form this request calls for");
    }
    if (!input.group(3).equals(nonce)) {
      throw new TamgaResponseSignatureException.InvalidException(
          "the nonce is not the one this request sent");
    }
    if (!sha256Digest(body).equals(contentDigest)) {
      throw new TamgaResponseSignatureException.InvalidException(
          "Content-Digest does not match the body");
    }
    int anchor = requestPath == null ? -1 : requestPath.indexOf(PATH_ANCHOR);
    if (anchor < 0) {
      throw new TamgaResponseSignatureException.InvalidException(
          "the request path has no /v1/ segment");
    }
    byte[] sig = decodeSignature(signature);
    final long created = Long.parseLong(input.group(1));
    final String keyId = input.group(2);

    String params = signatureInput.substring("sig1=".length());
    String base = "\"@status\": " + status + "\n"
        + "\"content-digest\": " + contentDigest + "\n"
        + "\"@method\";req: " + method.toUpperCase(java.util.Locale.ROOT) + "\n"
        + "\"@path\";req: " + requestPath.substring(anchor) + "\n"
        + (boundToRequestBody ? "\"content-digest\";req: " + sha256Digest(requestBody) + "\n" : "")
        + "\"@signature-params\": " + params;
    if (!signatureVerifies(keys, keyId, base.getBytes(StandardCharsets.UTF_8), sig)) {
      throw new TamgaResponseSignatureException.InvalidException("the signature does not verify");
    }

    long ts = bodyTimestamp(body);
    if (Math.abs(created - ts) > MAX_CREATED_SKEW_SECONDS) {
      throw new TamgaResponseSignatureException.InvalidException(
          "the signed time is too far from the response's own timestamp");
    }
  }

  private static byte[] decodeSignature(String header) {
    Matcher matcher = SIGNATURE.matcher(header);
    if (!matcher.matches()) {
      throw new TamgaResponseSignatureException.InvalidException(
          "Signature is not the expected form");
    }
    byte[] decoded;
    try {
      decoded = Base64.getDecoder().decode(matcher.group(1));
    } catch (IllegalArgumentException e) {
      throw new TamgaResponseSignatureException.InvalidException("Signature is not valid base64");
    }
    if (decoded.length != SIGNATURE_LENGTH) {
      throw new TamgaResponseSignatureException.InvalidException("Signature has the wrong length");
    }
    return decoded;
  }

  /** The key the response names first, then every other key in the set. */
  private static boolean signatureVerifies(SigningKeySet keys, String keyId, byte[] message,
      byte[] signature) {
    if (keys == null || keys.isEmpty()) {
      return false;
    }
    SigningKeySet.Entry named = keys.find(keyId);
    if (named != null && Ed25519.verify(named.publicKey(), message, signature)) {
      return true;
    }
    for (SigningKeySet.Entry entry : keys.entries()) {
      if (entry != named && Ed25519.verify(entry.publicKey(), message, signature)) {
        return true;
      }
    }
    return false;
  }

  /** Returns the body's timestamp in unix seconds, from {@code meta.ts} or a flat {@code ts}. */
  private static long bodyTimestamp(byte[] body) {
    JsonNode root;
    try {
      root = TamgaJsonMapper.instance().readTree(body);
    } catch (IOException e) {
      throw new TamgaResponseSignatureException.InvalidException("the body is not valid JSON");
    }
    JsonNode ts = root == null ? null : root.path("meta").get("ts");
    if (ts == null || ts.isNull()) {
      ts = root == null ? null : root.get("ts");
    }
    if (ts == null || !ts.isTextual()) {
      throw new TamgaResponseSignatureException.InvalidException("the body carries no timestamp");
    }
    try {
      return Instant.parse(ts.asText()).getEpochSecond();
    } catch (DateTimeParseException e) {
      throw new TamgaResponseSignatureException.InvalidException(
          "the body's timestamp is unreadable");
    }
  }

  /** Returns {@code sha-256=:<std base64>:} for {@code body}. */
  static String sha256Digest(byte[] body) {
    try {
      byte[] hash = MessageDigest.getInstance("SHA-256").digest(body);
      return "sha-256=:" + Base64.getEncoder().encodeToString(hash) + ":";
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is unavailable on this JVM", e);
    }
  }
}
