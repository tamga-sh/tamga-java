package sh.tamga.sdk.checkout;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.Iterator;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaResponseSignatureException;
import sh.tamga.sdk.model.SigningKey;
import sh.tamga.sdk.model.TamgaJsonMapper;

/**
 * Verifies a signed validation response: an RFC 9421 subset, ML-DSA-87 only, carried in the body.
 *
 * <p>A client opts in by sending {@code Tamga-Accept-Signature: algorithm="ml-dsa-87";
 * nonce="..."}. A signed {@code 2xx} reply keeps its status but its body becomes a JSON:API
 * document with only {@code meta}:
 *
 * <pre>
 * {"meta":{"signed":{"body":"&lt;std base64 of the original body&gt;",
 *   "content_digest":"sha-512=:...:", "signature_input":"sig1=(...);...",
 *   "signature":"sig1=:&lt;std base64 of the 4627-byte signature&gt;:"}}}
 * </pre>
 *
 * <p>The three last values are the RFC 9421 {@code Content-Digest}, {@code Signature-Input} and
 * {@code Signature} field values. They travel in the body because a 4627-byte signature in a
 * header overflows a reverse proxy's default response-header buffer; no signature header exists.
 * {@link #verify} returns the decoded {@code body} -- the bytes the endpoint would have sent
 * unsigned -- and only after every check passed: a failure is an exception, never the unverified
 * body.
 *
 * <p>The signature is pure ML-DSA-87 under the FIPS 204 context {@code
 * tamga/validation-response/v1}, and it is checked with the key whose {@code kid} equals the
 * signed {@code keyid} only, and only when that key is live ({@link SigningKey#isLive()}: status
 * exactly {@code "active"}, no {@code retired} time): a response is live, so the server signs it
 * with its active key. Trying every key in the set -- or accepting a retired one that is still in
 * the set for its old files -- would let a verdict signed with a retired key pass forever,
 * since nothing here reads the local clock: freshness is the distance between the signed {@code
 * created} and the {@code ts} inside the (digest-covered) body, and a stale replay fails through
 * its nonce, which the signature binds. Keys pinned with {@link SigningKeySet#ofPublicKeys} carry
 * no status and count as active.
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
  private static final String PATH_ANCHOR = "/v1/";
  private static final String[] ENVELOPE_MEMBERS = {
      "body", "content_digest", "signature_input", "signature"};

  /** The reply to a request that carried no body (quick-validate): four covered components. */
  private static final Pattern SIGNATURE_INPUT_NO_BODY = Pattern.compile(
      "sig1=\\(\"@status\" \"content-digest\" \"@method\";req \"@path\";req\\);"
          + "created=([0-9]{1,12});keyid=\"([0-9a-f]{16})\";alg=\"ml-dsa-87\";"
          + "nonce=\"([A-Za-z0-9_-]{16,64})\"");
  /** The reply to a request that carried a body: the request body's digest is covered too. */
  private static final Pattern SIGNATURE_INPUT_WITH_BODY = Pattern.compile(
      "sig1=\\(\"@status\" \"content-digest\" \"@method\";req \"@path\";req "
          + "\"content-digest\";req\\);"
          + "created=([0-9]{1,12});keyid=\"([0-9a-f]{16})\";alg=\"ml-dsa-87\";"
          + "nonce=\"([A-Za-z0-9_-]{16,64})\"");
  private static final Pattern SIGNATURE = Pattern.compile("sig1=:([A-Za-z0-9+/=]+):");

  /**
   * Refuses a duplicated key anywhere in the document and anything after its root value, so a
   * relay cannot smuggle a second {@code meta} or {@code signed} past the strict shape check.
   */
  private static final ObjectReader STRICT_READER = TamgaJsonMapper.strictReader();

  private static final SecureRandom RANDOM = new SecureRandom();

  private ResponseSignatureVerifier() {
  }

  /**
   * Returns a fresh nonce.
   *
   * @return 24 CSPRNG bytes as unpadded base64url (32 characters)
   */
  public static String newNonce() {
    byte[] bytes = new byte[NONCE_BYTES];
    RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  /**
   * Returns the {@code Tamga-Accept-Signature} header value that carries {@code nonce}.
   *
   * @param nonce the nonce the reply must echo
   * @return {@code algorithm="ml-dsa-87"; nonce="<nonce>"}
   */
  public static String acceptSignatureValue(String nonce) {
    return "algorithm=\"ml-dsa-87\"; nonce=\"" + nonce + "\"";
  }

  /**
   * Reports whether a response body claims to be a signed envelope, i.e. is a JSON object with a
   * {@code meta.signed} member. A body that claims it is then held to the strict shape by {@link
   * #verify}; a body that does not is an unsigned reply.
   *
   * @param body the raw response body, possibly {@code null}
   * @return whether the body is a JSON object carrying {@code meta.signed}
   */
  public static boolean isSignedEnvelope(byte[] body) {
    if (body == null) {
      return false;
    }
    try {
      JsonNode root = TamgaJsonMapper.instance().readTree(body);
      return root != null && root.isObject() && root.path("meta").has("signed");
    } catch (IOException e) {
      return false;
    }
  }

  /**
   * Verifies a signed response envelope against {@code keys} and returns the original body bytes
   * it carries, throwing on any failure.
   *
   * @param keys the trusted keys; only the one named by the signed {@code keyid} is used, and a
   *     key that is not live (retired, or any status but exactly {@code "active"}) is refused
   * @param method the request method
   * @param requestPath the raw path the client put on the wire, without query string; only the
   *     part from the first {@code /v1/} on is used, so a reverse proxy that prefixes a path still
   *     matches
   * @param requestBody the exact bytes the client sent as the request body, or {@code null} /
   *     empty when it sent none. This decides which {@code signature_input} form is acceptable --
   *     five components with a body, four without -- and supplies the request digest the
   *     signature must cover. It is never read from the response.
   * @param nonce the nonce this request sent
   * @param status the response status code
   * @param envelope the response body as received (after any transport decompression)
   * @return the decoded {@code meta.signed.body} bytes
   * @throws TamgaResponseSignatureException.InvalidException on any failure
   */
  public static byte[] verify(SigningKeySet keys, String method, String requestPath,
      byte[] requestBody, String nonce, int status, byte[] envelope) {
    Envelope signed = parseEnvelope(envelope);

    boolean boundToRequestBody = requestBody != null && requestBody.length > 0;
    Matcher input = (boundToRequestBody ? SIGNATURE_INPUT_WITH_BODY : SIGNATURE_INPUT_NO_BODY)
        .matcher(signed.signatureInput);
    if (!input.matches()) {
      throw invalid("signature_input is not the form this request calls for");
    }
    if (!input.group(3).equals(nonce)) {
      throw invalid("the nonce is not the one this request sent");
    }
    if (!sha512Digest(signed.body).equals(signed.contentDigest)) {
      throw invalid("content_digest does not match the body");
    }
    int anchor = requestPath == null ? -1 : requestPath.indexOf(PATH_ANCHOR);
    if (anchor < 0 || method == null) {
      throw invalid("the request path has no /v1/ segment");
    }
    byte[] sig = decodeSignature(signed.signature);
    final long created = Long.parseLong(input.group(1));
    final String keyId = input.group(2);

    String params = signed.signatureInput.substring("sig1=".length());
    String base = "\"@status\": " + status + "\n"
        + "\"content-digest\": " + signed.contentDigest + "\n"
        + "\"@method\";req: " + method.toUpperCase(Locale.ROOT) + "\n"
        + "\"@path\";req: " + requestPath.substring(anchor) + "\n"
        + (boundToRequestBody ? "\"content-digest\";req: " + sha512Digest(requestBody) + "\n" : "")
        + "\"@signature-params\": " + params;
    SigningKeySet.Entry named = keys == null ? null : keys.find(keyId);
    if (named == null) {
      throw invalid("the response names signing key '" + keyId
          + "', which is not in the trusted key set");
    }
    // A validation response is live: the server signs it with its active key at the moment it
    // answers. A retired key only still verifies files and proofs issued before the rotation, and
    // a missing or unknown status is not "active" (the status text itself is not echoed).
    if (!named.key().isLive()) {
      throw invalid("the response names signing key '" + keyId
          + "', which is not live (retired, or not exactly status \"active\"); a live response"
          + " is signed by the active key");
    }
    if (!MlDsa87.verify(named.publicKey(), base.getBytes(StandardCharsets.UTF_8), sig,
        MlDsa87.Context.VALIDATION_RESPONSE)) {
      throw invalid("the signature does not verify");
    }

    long ts = bodyTimestamp(signed.body);
    if (Math.abs(created - ts) > MAX_CREATED_SKEW_SECONDS) {
      throw invalid("the signed time is too far from the response's own timestamp");
    }
    return signed.body.clone();
  }

  /** The four strings of a strictly parsed envelope, with {@code body} already decoded. */
  private static final class Envelope {
    private final byte[] body;
    private final String contentDigest;
    private final String signatureInput;
    private final String signature;

    Envelope(byte[] body, String contentDigest, String signatureInput, String signature) {
      this.body = body;
      this.contentDigest = contentDigest;
      this.signatureInput = signatureInput;
      this.signature = signature;
    }
  }

  private static Envelope parseEnvelope(byte[] envelope) {
    if (envelope == null) {
      throw invalid("the response has no body");
    }
    JsonNode root;
    try {
      root = STRICT_READER.readTree(envelope);
    } catch (IOException e) {
      throw invalid("the envelope is not well-formed JSON without duplicate keys");
    }
    JsonNode meta = onlyMember(root, "meta");
    JsonNode signed = onlyMember(meta, "signed");
    if (signed == null || !signed.isObject() || signed.size() != ENVELOPE_MEMBERS.length) {
      throw invalid("the envelope is not exactly {\"meta\":{\"signed\":{...four strings...}}}");
    }
    String[] values = new String[ENVELOPE_MEMBERS.length];
    for (int i = 0; i < ENVELOPE_MEMBERS.length; i++) {
      JsonNode value = signed.get(ENVELOPE_MEMBERS[i]);
      if (value == null || !value.isTextual()) {
        throw invalid("meta.signed." + ENVELOPE_MEMBERS[i] + " is missing or not a string");
      }
      values[i] = value.asText();
    }
    if (!isPaddedBase64(values[0])) {
      throw invalid("meta.signed.body is not padded standard base64");
    }
    return new Envelope(Base64.getDecoder().decode(values[0]), values[1], values[2], values[3]);
  }

  /** The value of {@code name} when it is the object's one and only member, else a failure. */
  private static JsonNode onlyMember(JsonNode node, String name) {
    if (node == null || !node.isObject() || node.size() != 1) {
      throw invalid("the envelope is not exactly {\"meta\":{\"signed\":{...}}}");
    }
    Iterator<String> names = node.fieldNames();
    if (!name.equals(names.next())) {
      throw invalid("the envelope is not exactly {\"meta\":{\"signed\":{...}}}");
    }
    return node.get(name);
  }

  private static byte[] decodeSignature(String value) {
    Matcher matcher = SIGNATURE.matcher(value);
    if (!matcher.matches()) {
      throw invalid("signature is not the expected form");
    }
    if (!isPaddedBase64(matcher.group(1))) {
      throw invalid("signature is not valid padded base64");
    }
    byte[] decoded = Base64.getDecoder().decode(matcher.group(1));
    if (decoded.length != MlDsa87.SIGNATURE_LENGTH) {
      throw invalid("signature has the wrong length");
    }
    return decoded;
  }

  /**
   * Standard alphabet, padded to a multiple of four. Checked by hand rather than with a regex, so
   * a large body cannot exhaust the regex engine's stack; {@link Base64.Decoder} alone would also
   * accept a missing pad.
   */
  private static boolean isPaddedBase64(String value) {
    int length = value.length();
    if (length % 4 != 0) {
      return false;
    }
    int padding = length > 0 && value.charAt(length - 1) == '='
        ? (length > 1 && value.charAt(length - 2) == '=' ? 2 : 1) : 0;
    for (int i = 0; i < length - padding; i++) {
      char c = value.charAt(i);
      boolean alphabet = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
          || c == '+' || c == '/';
      if (!alphabet) {
        return false;
      }
    }
    return true;
  }

  /** Returns the body's timestamp in unix seconds, from {@code meta.ts} or a flat {@code ts}. */
  private static long bodyTimestamp(byte[] body) {
    JsonNode root;
    try {
      root = STRICT_READER.readTree(body);
    } catch (IOException e) {
      throw invalid("the body is not valid JSON");
    }
    JsonNode ts = root == null ? null : root.path("meta").get("ts");
    if (ts == null || ts.isNull()) {
      ts = root == null ? null : root.get("ts");
    }
    if (ts == null || !ts.isTextual()) {
      throw invalid("the body carries no timestamp");
    }
    try {
      return Instant.parse(ts.asText()).getEpochSecond();
    } catch (DateTimeParseException e) {
      throw invalid("the body's timestamp is unreadable");
    }
  }

  private static TamgaResponseSignatureException.InvalidException invalid(String reason) {
    return new TamgaResponseSignatureException.InvalidException(reason);
  }

  /** Returns {@code sha-512=:<std base64>:} for {@code body}. */
  static String sha512Digest(byte[] body) {
    try {
      byte[] hash = MessageDigest.getInstance("SHA-512").digest(body);
      return "sha-512=:" + Base64.getEncoder().encodeToString(hash) + ":";
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-512 is unavailable on this JVM", e);
    }
  }
}
