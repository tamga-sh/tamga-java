package sh.tamga.sdk.offline;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.model.TamgaJsonMapper;

/**
 * Opens a {@code .tamga} bundle: steps 1 to 3 of the import order.
 *
 * <p>Nothing of {@code enc} is decoded, and no member of the envelope other than the three that
 * select the check is read, until a trusted key has vouched for the bytes of {@code enc}. Every
 * failure on the way, the shape checks that follow the signature included, is the one {@link
 * OfflineException.Code#BUNDLE_INVALID} with one fixed message: a forgery learns nothing about
 * which check it failed, and the shape rules the issuer applies are checked again on read.
 *
 * <p>Unknown members are tolerated in the envelope and in the payload: the signature covers
 * {@code enc} as a string, so a member the server adds later cannot be smuggled in, and a
 * deployed SDK must keep working when one appears. A duplicated member is refused.
 */
final class BundleReader {

  static final String PEM_HEADER = "-----BEGIN TAMGA OFFLINE BUNDLE-----";
  static final String PEM_FOOTER = "-----END TAMGA OFFLINE BUNDLE-----";
  /** A bundle is about 25 to 30 KB; anything near this is not one. */
  static final int MAX_BUNDLE_BYTES = 1024 * 1024;

  private static final String ALG = "base64+ml-dsa-87";
  private static final String RESOURCE_TYPE = "offline-bundles";
  private static final int DIGEST_LENGTH = 64;

  private BundleReader() {
  }

  /** Which keys of the compiled-in set may vouch for a bundle. */
  enum KeyUse {
    /** A fresh bundle being imported: only live (active) keys. */
    IMPORT,
    /** A bundle already installed: any key of the set, so a later rotation cannot brick it. */
    INSTALLED
  }

  /** A bundle whose signature verified and whose payload has the issuer's shape. */
  static final class Opened {
    final BundleInfo info;
    final String accountId;
    final String productId;
    final String fingerprint;
    final String licenseFile;
    final String machineFile;
    /** The bundle re-armoured from its signed members only: what the state keeps. */
    final String canonical;

    Opened(BundleInfo info, String accountId, String productId, String fingerprint,
        String licenseFile, String machineFile, String canonical) {
      this.canonical = canonical;
      this.info = info;
      this.accountId = accountId;
      this.productId = productId;
      this.fingerprint = fingerprint;
      this.licenseFile = licenseFile;
      this.machineFile = machineFile;
    }
  }

  static Opened open(String text, SigningKeySet keys, KeyUse keyUse) {
    try {
      return openChecked(text, keys, keyUse);
    } catch (OfflineException e) {
      throw e;
    } catch (RuntimeException | IOException e) {
      // Whatever a malformed input provokes (a codec, the JSON reader), the caller sees one error.
      throw OfflineException.bundleInvalid();
    }
  }

  private static Opened openChecked(String text, SigningKeySet keys, KeyUse keyUse)
      throws IOException {
    if (text == null || text.length() > MAX_BUNDLE_BYTES
        || text.getBytes(StandardCharsets.UTF_8).length > MAX_BUNDLE_BYTES) {
      throw OfflineException.bundleInvalid();
    }
    String body = armourBody(text);
    JsonNode envelope = TamgaJsonMapper.strictReader().readTree(
        Base64.getDecoder().decode(body));
    if (envelope == null || !envelope.isObject() || !isText(envelope, "enc")
        || !isText(envelope, "sig") || !isText(envelope, "alg")
        || !ALG.equals(envelope.get("alg").asText())) {
      throw OfflineException.bundleInvalid();
    }
    String enc = envelope.get("enc").asText();
    String sig = envelope.get("sig").asText();
    byte[] signature = strictBase64(sig);
    // The signature covers the base64 STRING of enc, as transmitted -- not its decoded bytes.
    byte[] message = enc.getBytes(StandardCharsets.UTF_8);
    SigningKeySet set = keys == null ? SigningKeySet.empty() : keys;
    boolean vouched = keyUse == KeyUse.IMPORT
        ? set.verifiesWithLiveKey(message, signature, MlDsa87.Context.OFFLINE_BUNDLE)
        : set.verifiesWithAnyKey(message, signature, MlDsa87.Context.OFFLINE_BUNDLE);
    if (!vouched) {
      throw OfflineException.bundleInvalid();
    }
    return shape(TamgaJsonMapper.strictReader().readTree(strictBase64(enc)),
        canonicalText(enc, sig));
  }

  /**
   * Decodes standard base64 only if the text is exactly what the encoder would write for those
   * bytes: the JDK decoder also accepts missing padding and non-zero padding bits, two spellings
   * of the same bytes that would let a stored record grow without breaking the signature.
   */
  private static byte[] strictBase64(String text) {
    byte[] decoded = Base64.getDecoder().decode(text);
    if (!Base64.getEncoder().encodeToString(decoded).equals(text)) {
      throw OfflineException.bundleInvalid();
    }
    return decoded;
  }

  /**
   * The bundle as the issuer armours it, from the signed members alone: unknown members and
   * padding (which no signature covers) are dropped, so they cannot grow the stored record.
   */
  private static String canonicalText(String enc, String sig) throws IOException {
    ObjectNode envelope = TamgaJsonMapper.instance().createObjectNode();
    envelope.put("enc", enc);
    envelope.put("sig", sig);
    envelope.put("alg", ALG);
    String body = Base64.getEncoder().encodeToString(
        TamgaJsonMapper.instance().writeValueAsBytes(envelope));
    return PEM_HEADER + "\n" + body + "\n" + PEM_FOOTER + "\n";
  }

  private static Opened shape(JsonNode payload, String canonical) {
    if (payload == null || !payload.isObject()) {
      throw OfflineException.bundleInvalid();
    }
    JsonNode data = payload.get("data");
    JsonNode meta = payload.get("meta");
    if (data == null || !data.isObject() || meta == null || !meta.isObject()
        || !RESOURCE_TYPE.equals(textOrNull(data, "type"))) {
      throw OfflineException.bundleInvalid();
    }
    JsonNode attributes = data.get("attributes");
    if (attributes == null || !attributes.isObject()) {
      throw OfflineException.bundleInvalid();
    }
    String jti = canonicalId(meta, "jti");
    long issuedAt = integer(meta, "iat");
    Long expiresAt = meta.has("exp") ? Long.valueOf(integer(meta, "exp")) : null;
    RequestKind kind = RequestKind.fromWire(textOrNull(attributes, "kind"));
    String nonce = textOrNull(attributes, "request_nonce");
    String digest = textOrNull(attributes, "request_digest");
    String kid = textOrNull(meta, "kid");
    String fingerprint = textOrNull(attributes, "fingerprint");
    String licenseFile = textOrNull(attributes, "license_file");
    String machineFile = textOrNull(attributes, "machine_file");
    if (!jti.equals(textOrNull(data, "id")) || issuedAt < 0
        || (expiresAt != null && expiresAt <= issuedAt)
        || kind == null || kind == RequestKind.DEACTIVATE
        || !RequestEncoder.isCanonicalNonce(nonce) || !isLowerHexDigest(digest)
        || kid == null || fingerprint == null || licenseFile == null || machineFile == null) {
      throw OfflineException.bundleInvalid();
    }
    String licenseId = canonicalId(attributes, "license_id");
    String machineId = canonicalId(attributes, "machine_id");
    BundleInfo info = new BundleInfo(kind, jti, issuedAt, expiresAt, kid, licenseId, machineId,
        nonce, digest);
    return new Opened(info, canonicalId(attributes, "account_id"),
        canonicalId(attributes, "product_id"), fingerprint, licenseFile, machineFile, canonical);
  }

  /** The base64 between the armour lines, ASCII whitespace removed wherever it appears. */
  private static String armourBody(String text) {
    String trimmed = trimAsciiWhitespace(text);
    if (!trimmed.startsWith(PEM_HEADER) || !trimmed.endsWith(PEM_FOOTER)
        || trimmed.length() < PEM_HEADER.length() + PEM_FOOTER.length()) {
      throw OfflineException.bundleInvalid();
    }
    String inner = trimmed.substring(PEM_HEADER.length(), trimmed.length() - PEM_FOOTER.length());
    StringBuilder compact = new StringBuilder(inner.length());
    for (int i = 0; i < inner.length(); i++) {
      char c = inner.charAt(i);
      if (!isAsciiWhitespace(c)) {
        compact.append(c);
      }
    }
    return compact.toString();
  }

  private static String trimAsciiWhitespace(String text) {
    int start = 0;
    int end = text.length();
    while (start < end && isAsciiWhitespace(text.charAt(start))) {
      start++;
    }
    while (end > start && isAsciiWhitespace(text.charAt(end - 1))) {
      end--;
    }
    return text.substring(start, end);
  }

  private static boolean isAsciiWhitespace(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
  }

  private static boolean isText(JsonNode node, String name) {
    JsonNode member = node.get(name);
    return member != null && member.isTextual();
  }

  private static String textOrNull(JsonNode node, String name) {
    return isText(node, name) ? node.get(name).asText() : null;
  }

  private static String canonicalId(JsonNode node, String name) {
    String value = textOrNull(node, name);
    if (!Ids.isCanonical(value)) {
      throw OfflineException.bundleInvalid();
    }
    return value;
  }

  private static long integer(JsonNode node, String name) {
    JsonNode member = node.get(name);
    if (member == null || !member.isIntegralNumber() || !member.canConvertToLong()) {
      throw OfflineException.bundleInvalid();
    }
    return member.asLong();
  }

  private static boolean isLowerHexDigest(String value) {
    if (value == null || value.length() != DIGEST_LENGTH) {
      return false;
    }
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
        return false;
      }
    }
    return true;
  }
}
