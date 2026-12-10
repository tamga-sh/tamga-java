package sh.tamga.sdk.model;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;

/**
 * Strict readers for the payload inside a signature-verified {@code .lic} or {@code .machine}
 * file.
 *
 * <p>The online decoders in this package are deliberately lenient (an unreadable timestamp becomes
 * {@code null}). That is the wrong default for signed input: a field the server signed but this
 * SDK cannot read must stop the verification, not quietly turn into "no expiry" or "not
 * suspended".
 */
final class VerifiedPayloadNodes {

  private VerifiedPayloadNodes() {
  }

  /** Parses {@code json} and requires an object at the root. */
  static JsonNode root(byte[] json, String what) throws IOException {
    JsonNode root = TamgaJsonMapper.strictReader().readTree(json);
    if (root == null || !root.isObject()) {
      throw new IOException(what + " resource payload is empty.");
    }
    return root;
  }

  /** The {@code data} object of a payload, for the lenient (claims-free) parse path. */
  static JsonNode data(byte[] json, String what) throws IOException {
    return requireData(root(json, what), what);
  }

  static JsonNode requireData(JsonNode root, String what) throws IOException {
    JsonNode data = root.get("data");
    if (data == null || !data.isObject()) {
      throw new IOException(what + " resource payload is missing its data object.");
    }
    return data;
  }

  static LicenseFileClaims claims(JsonNode root, String what) throws IOException {
    JsonNode meta = root.get("meta");
    if (meta == null || !meta.isObject()) {
      throw new IOException(
          what + " file payload is missing the signed 'meta' claims (this looks like a pre-v2"
              + " file).");
    }
    requireUnixSecondsIfPresent(meta, "iat", what);
    requireUnixSecondsIfPresent(meta, "exp", what);
    return TamgaJsonMapper.instance().treeToValue(meta, LicenseFileClaims.class);
  }

  /**
   * A signed time claim is a JSON integer in {@code [0, Long.MAX_VALUE]}. Jackson would otherwise
   * coerce {@code 1.5}, {@code "123"} or {@code -1} into a {@code long} and the file would be
   * judged on a value the server never wrote.
   */
  private static void requireUnixSecondsIfPresent(JsonNode meta, String claim, String what)
      throws IOException {
    JsonNode node = meta.get(claim);
    if (node == null || node.isNull()) {
      return;
    }
    if (!node.isIntegralNumber() || !node.canConvertToLong() || node.asLong() < 0) {
      throw new IOException(what + " file payload has a signed '" + claim
          + "' claim that is not a non-negative integer.");
    }
  }

  static void requireText(JsonNode attrs, String field, String what) throws IOException {
    JsonNode node = attrs.get(field);
    if (node == null || !node.isTextual() || node.asText().isEmpty()) {
      throw new IOException(what + " file payload is missing the signed '" + field
          + "' attribute.");
    }
  }

  static void requireInstantIfPresent(JsonNode attrs, String field, String what)
      throws IOException {
    JsonNode node = attrs.get(field);
    if (node == null || node.isNull()) {
      return;
    }
    boolean readable = node.isTextual();
    if (readable) {
      try {
        Instant.parse(node.asText());
      } catch (DateTimeParseException e) {
        readable = false;
      }
    }
    if (!readable) {
      throw new IOException(what + " file payload has an unreadable '" + field + "' timestamp.");
    }
  }

  static void requireBooleanIfPresent(JsonNode attrs, String field, String what)
      throws IOException {
    JsonNode node = attrs.get(field);
    if (node != null && !node.isNull() && !node.isBoolean()) {
      throw new IOException(what + " file payload has a non-boolean '" + field + "' attribute.");
    }
  }
}
