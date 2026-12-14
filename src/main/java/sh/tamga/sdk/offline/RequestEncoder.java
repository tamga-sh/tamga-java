package sh.tamga.sdk.offline;

import com.fasterxml.jackson.core.JsonEncoding;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonGenerator;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;

/**
 * Builds the {@code tor1} request text from its parts, in the member order of the wire contract,
 * after checking every member by the rules the server applies.
 *
 * <p>The payload is written member by member and never through a map: the order is part of the
 * contract and the server hashes the text exactly as transmitted. {@code license_id} and {@code
 * machine_id} are always present, {@code null} when unset; unset machine members are omitted.
 */
final class RequestEncoder {

  /** Every request text starts with this. */
  static final String PREFIX = "tor1.";
  /** The whole text, prefix included, is at most this many bytes (a QR code at level M). */
  static final int MAX_REQUEST_BYTES = 1536;
  /** The nonce is this many CSPRNG bytes before encoding. */
  static final int NONCE_BYTES = 32;

  private static final int MAX_FINGERPRINT_BYTES = 255;
  private static final int MAX_SDK_BYTES = 64;
  private static final int MAX_LABEL_BYTES = 64;
  private static final int MAX_MACHINE_TEXT_BYTES = 255;
  private static final int NONCE_TEXT_LENGTH = 43;
  private static final char[] HEX = "0123456789abcdef".toCharArray();
  private static final JsonFactory JSON = new JsonFactory();

  private RequestEncoder() {
  }

  /** Everything a request is made of. */
  static final class Inputs {
    final RequestKind kind;
    final String accountId;
    final String productId;
    final String licenseId;
    final String machineId;
    final String fingerprint;
    final String scheme;
    final String source;
    final MachineInfo machine;
    final String nonce;
    final long iat;
    final String sdk;

    Inputs(RequestKind kind, String accountId, String productId, String licenseId,
        String machineId, String fingerprint, String scheme, String source, MachineInfo machine,
        String nonce, long iat, String sdk) {
      this.kind = kind;
      this.accountId = accountId;
      this.productId = productId;
      this.licenseId = licenseId;
      this.machineId = machineId;
      this.fingerprint = fingerprint;
      this.scheme = scheme;
      this.source = source;
      this.machine = machine == null ? MachineInfo.none() : machine;
      this.nonce = nonce;
      this.iat = iat;
      this.sdk = sdk;
    }
  }

  /** Validates {@code inputs} and builds the request; {@code pageBaseUrl} may be {@code null}. */
  static OfflineRequest encode(Inputs inputs, String pageBaseUrl) {
    validate(inputs);
    String text = PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(json(inputs));
    if (text.getBytes(StandardCharsets.US_ASCII).length > MAX_REQUEST_BYTES) {
      throw OfflineException.invalidRequest("the request is longer than " + MAX_REQUEST_BYTES
          + " bytes; shorten the machine description");
    }
    return wrap(inputs.kind, text, inputs.nonce, inputs.accountId, inputs.fingerprint,
        pageBaseUrl);
  }

  /**
   * Derives the file name, URL and digest of an already encoded text; also used to show a stored
   * request or receipt again.
   */
  static OfflineRequest wrap(RequestKind kind, String text, String nonce, String accountId,
      String fingerprint, String pageBaseUrl) {
    byte[] fingerprintHash = sha256(fingerprint.getBytes(StandardCharsets.UTF_8));
    String fileName = "tamga-" + kind.wireName() + "-" + hex(Arrays.copyOf(fingerprintHash, 4))
        + ".req";
    String url = null;
    if (pageBaseUrl != null) {
      url = stripTrailingSlashes(pageBaseUrl) + "/" + accountId + "/activate#r=" + text;
    }
    return new OfflineRequest(kind, text, fileName, url, nonce, digest(text));
  }

  /** Lower-case hex SHA-256 of the text's ASCII bytes. */
  static String digest(String text) {
    return hex(sha256(text.getBytes(StandardCharsets.US_ASCII)));
  }

  /** A fresh random nonce, base64url without padding. */
  static String newNonce(java.security.SecureRandom random) {
    byte[] bytes = new byte[NONCE_BYTES];
    random.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  /** Whether {@code nonce} is the canonical base64url form of exactly 32 bytes. */
  static boolean isCanonicalNonce(String nonce) {
    if (nonce == null || nonce.length() != NONCE_TEXT_LENGTH) {
      return false;
    }
    byte[] decoded;
    try {
      decoded = Base64.getUrlDecoder().decode(nonce);
    } catch (IllegalArgumentException e) {
      return false;
    }
    return decoded.length == NONCE_BYTES
        && nonce.equals(Base64.getUrlEncoder().withoutPadding().encodeToString(decoded));
  }

  static String hex(byte[] bytes) {
    StringBuilder out = new StringBuilder(bytes.length * 2);
    for (byte value : bytes) {
      out.append(HEX[(value >> 4) & 0x0f]).append(HEX[value & 0x0f]);
    }
    return out.toString();
  }

  private static void validate(Inputs in) {
    require(Ids.isCanonical(in.accountId), "account id");
    require(Ids.isCanonical(in.productId), "product id");
    require(in.licenseId == null || Ids.isCanonical(in.licenseId), "license id");
    require(in.machineId == null || Ids.isCanonical(in.machineId), "machine id");
    if (in.kind == RequestKind.ACTIVATE) {
      require(in.machineId == null, "an activation carries no machine id");
    } else {
      require(in.licenseId != null && in.machineId != null,
          in.kind.wireName() + " needs the license id and the machine id");
    }
    require(in.fingerprint != null && !in.fingerprint.isEmpty()
        && in.fingerprint.indexOf(0) < 0 && FreeText.isWellFormed(in.fingerprint)
        && in.fingerprint.getBytes(StandardCharsets.UTF_8).length <= MAX_FINGERPRINT_BYTES,
        "fingerprint must be 1 to " + MAX_FINGERPRINT_BYTES + " bytes without U+0000");
    require(FreeText.isValid(in.scheme, MAX_LABEL_BYTES), "fingerprint scheme");
    require(in.source == null || FreeText.isValid(in.source, MAX_LABEL_BYTES),
        "fingerprint source");
    require(isCanonicalNonce(in.nonce), "nonce");
    validateSdk(in.sdk);
    MachineInfo machine = in.machine;
    requireText(machine.name(), "machine name");
    requireText(machine.hostname(), "machine hostname");
    requireText(machine.platform(), "machine platform");
    require(machine.cores() == null || machine.cores() >= 0, "machine cores is negative");
    require(machine.memory() == null || machine.memory() >= 0, "machine memory is negative");
    require(machine.disk() == null || machine.disk() >= 0, "machine disk is negative");
  }

  private static void validateSdk(String sdk) {
    require(FreeText.isValid(sdk, MAX_SDK_BYTES), "sdk identifier");
    int slash = sdk.indexOf('/');
    require(slash >= 0 && hasNonWhiteSpace(sdk.substring(0, slash))
        && hasNonWhiteSpace(sdk.substring(slash + 1)), "sdk identifier");
  }

  private static boolean hasNonWhiteSpace(String part) {
    return part.codePoints().anyMatch(codePoint -> !FreeText.isWhiteSpace(codePoint));
  }

  private static void requireText(String value, String what) {
    require(value == null || FreeText.isValid(value, MAX_MACHINE_TEXT_BYTES), what);
  }

  private static void require(boolean condition, String what) {
    if (!condition) {
      throw OfflineException.invalidRequest(what);
    }
  }

  private static byte[] json(Inputs in) {
    ByteArrayOutputStream out = new ByteArrayOutputStream(512);
    try (JsonGenerator json = JSON.createGenerator(out, JsonEncoding.UTF8)) {
      json.writeStartObject();
      json.writeNumberField("v", 1);
      json.writeStringField("kind", in.kind.wireName());
      json.writeStringField("account_id", in.accountId);
      json.writeStringField("product_id", in.productId);
      writeNullable(json, "license_id", in.licenseId);
      writeNullable(json, "machine_id", in.machineId);
      json.writeStringField("fingerprint", in.fingerprint);
      json.writeObjectFieldStart("fingerprint_meta");
      json.writeStringField("scheme", in.scheme);
      if (in.source != null) {
        json.writeStringField("source", in.source);
      }
      json.writeEndObject();
      json.writeObjectFieldStart("machine");
      writeOptional(json, "name", in.machine.name());
      writeOptional(json, "hostname", in.machine.hostname());
      writeOptional(json, "platform", in.machine.platform());
      if (in.machine.cores() != null) {
        json.writeNumberField("cores", in.machine.cores());
      }
      if (in.machine.memory() != null) {
        json.writeNumberField("memory", in.machine.memory());
      }
      if (in.machine.disk() != null) {
        json.writeNumberField("disk", in.machine.disk());
      }
      json.writeEndObject();
      json.writeStringField("nonce", in.nonce);
      json.writeNumberField("iat", in.iat);
      json.writeStringField("sdk", in.sdk);
      json.writeEndObject();
    } catch (IOException e) {
      // A byte-array sink does not fail; reaching this is a broken JVM, not a caller mistake.
      throw new OfflineException(OfflineException.Code.INTERNAL,
          "The request could not be serialized.", e);
    }
    return out.toByteArray();
  }

  private static void writeNullable(JsonGenerator json, String name, String value)
      throws IOException {
    if (value == null) {
      json.writeNullField(name);
    } else {
      json.writeStringField(name, value);
    }
  }

  private static void writeOptional(JsonGenerator json, String name, String value)
      throws IOException {
    if (value != null) {
      json.writeStringField(name, value);
    }
  }

  private static String stripTrailingSlashes(String url) {
    int end = url.length();
    while (end > 0 && url.charAt(end - 1) == '/') {
      end--;
    }
    return url.substring(0, end);
  }

  private static byte[] sha256(byte[] data) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(data);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is unavailable in this JVM.", e);
    }
  }
}
