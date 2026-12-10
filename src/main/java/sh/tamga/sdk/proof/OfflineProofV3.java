package sh.tamga.sdk.proof;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.TamgaJsonMapper;

/**
 * Verifies a v3 offline proof: {@code v3.<payload>.<signature>}, a pure ML-DSA-87 signature (4627
 * bytes, base64url) under the FIPS 204 context {@code tamga/offline-proof/v3} ({@link
 * MlDsa87.Context#OFFLINE_PROOF}), with a signed issue time, license state and the machine it was
 * minted for. It is the only proof the server issues; the earlier {@code v1x0.} (RSA) and {@code
 * v2.} (Ed25519) forms were removed with their algorithms and are refused here as unrecognised.
 * A licence-file, machine-file or validation-response signature never verifies as a proof, even
 * over the same bytes, because each is made under its own context.
 *
 * <p>A proof can be refused for being old, for being issued in the future, and for belonging to
 * another product's license.
 *
 * <p>The signature covers the ASCII bytes of the middle segment, so it is verified <b>before</b>
 * that segment is decoded. Checks then run in a fixed order: format, signature, parse, version,
 * account/machine/fingerprint, optional license and product, suspended flag, issue time, age,
 * optional dataset.
 *
 * <p>To make a proof single-use, put a nonce of your own in {@code dataset} when requesting it and
 * require the same dataset here ({@link Expected.Builder#dataset}).
 */
public final class OfflineProofV3 {

  /** The prefix every v3 proof starts with. */
  public static final String VERSION_PREFIX = "v3.";

  /** Pass as {@code maxAge} to accept a proof of any age. An explicit choice, never a default. */
  public static final Duration UNLIMITED = Duration.ofSeconds(Long.MAX_VALUE / 4);

  private static final long FUTURE_TOLERANCE_SECONDS = 60L;
  private static final Pattern SEGMENT = Pattern.compile("^[A-Za-z0-9_-]+$");
  private static final int EXPECTED_SIGNATURE_LENGTH = MlDsa87.SIGNATURE_LENGTH;
  private static final int PROOF_VERSION = 3;

  private OfflineProofV3() {
  }

  /** What the caller knows to be true of the proof it expects. */
  public static final class Expected {
    private final String accountId;
    private final String machineId;
    private final String fingerprint;
    private final String licenseId;
    private final String productId;
    private final Map<String, Object> dataset;

    private Expected(Builder builder) {
      this.accountId = builder.accountId;
      this.machineId = builder.machineId;
      this.fingerprint = builder.fingerprint;
      this.licenseId = builder.licenseId;
      this.productId = builder.productId;
      this.dataset = builder.dataset == null ? null
          : Collections.unmodifiableMap(new LinkedHashMap<>(builder.dataset));
    }

    /** Starts the expectations every proof must meet: account, machine and fingerprint. */
    public static Builder builder(String accountId, String machineId, String fingerprint) {
      return new Builder(accountId, machineId, fingerprint);
    }

    /** Builds {@link Expected}. */
    public static final class Builder {
      private final String accountId;
      private final String machineId;
      private final String fingerprint;
      private String licenseId;
      private String productId;
      private Map<String, Object> dataset;

      private Builder(String accountId, String machineId, String fingerprint) {
        this.accountId = Objects.requireNonNull(accountId, "accountId");
        this.machineId = Objects.requireNonNull(machineId, "machineId");
        this.fingerprint = Objects.requireNonNull(fingerprint, "fingerprint");
      }

      /** Also requires {@code license.id}; a different one is {@code LICENSE_MISMATCH}. */
      public Builder licenseId(String value) {
        this.licenseId = value;
        return this;
      }

      /** Also requires {@code license.product_id}; a different one is {@code PRODUCT_MISMATCH}. */
      public Builder productId(String value) {
        this.productId = value;
        return this;
      }

      /**
       * Also requires the signed {@code dataset} to deep-equal this -- the verifier-nonce check.
       */
      public Builder dataset(Map<String, Object> value) {
        this.dataset = value == null ? null : new LinkedHashMap<>(value);
        return this;
      }

      /**
       * Builds the expectations.
       */
      public Expected build() {
        return new Expected(this);
      }
    }
  }

  /** A verified proof's payload. */
  public static final class Verified {
    private final JsonNode payload;

    private Verified(JsonNode payload) {
      this.payload = payload;
    }

    /** The signed issue time, unix seconds. */
    public long issuedAt() {
      return payload.path("iat").asLong();
    }

    /** The signed key id the proof names. */
    public String keyId() {
      return payload.path("kid").asText(null);
    }

    /** The signed license expiry (RFC 3339), or {@code null}. */
    public String licenseExpiry() {
      JsonNode expiry = payload.path("license").get("expiry");
      return expiry == null || expiry.isNull() ? null : expiry.asText();
    }

    /** A copy of the whole verified payload, so a future signed field is not lost. */
    public JsonNode raw() {
      return payload.deepCopy();
    }
  }

  /** As {@link #verify(String, SigningKeySet, Expected, Duration, long)} at the system time. */
  public static Verified verify(String proof, SigningKeySet keys, Expected expected,
      Duration maxAge) {
    return verify(proof, keys, expected, maxAge, System.currentTimeMillis() / 1000L);
  }

  /**
   * Verifies {@code proof}.
   *
   * @param proof the {@code meta.proof} value
   * @param keys the trusted keys; compile the account's public key into your build
   * @param expected what the proof must be about
   * @param maxAge the oldest acceptable proof; {@link #UNLIMITED} to accept any age. Required, so
   *     that never expiring is a decision rather than an omission. A negative duration is refused.
   * @param nowUnixSeconds the trusted current time; a negative value is refused
   * @throws TamgaCheckoutException.OfflineFileFormatException if the proof is malformed
   * @throws TamgaCheckoutException.SignatureVerificationException if no key verifies it; the
   *     message names the set's own key ids and nothing from the proof
   * @throws IllegalArgumentException if {@code maxAge} or {@code nowUnixSeconds} is negative
   */
  public static Verified verify(String proof, SigningKeySet keys, Expected expected,
      Duration maxAge, long nowUnixSeconds) {
    Objects.requireNonNull(keys, "keys");
    Objects.requireNonNull(expected, "expected");
    Objects.requireNonNull(maxAge, "maxAge (use OfflineProofV3.UNLIMITED to accept any age)");
    // Fail closed: a negative age or clock would make "now - iat > maxAge" pass for any proof.
    if (maxAge.isNegative()) {
      throw new IllegalArgumentException("maxAge must not be negative; got " + maxAge + ".");
    }
    if (nowUnixSeconds < 0) {
      throw new IllegalArgumentException(
          "nowUnixSeconds must not be negative; got " + nowUnixSeconds + ".");
    }
    if (proof == null) {
      throw new TamgaCheckoutException.OfflineFileFormatException("The offline proof is null.");
    }

    String[] parts = proof.split("\\.", -1);
    if (parts.length != 3 || !VERSION_PREFIX.equals(parts[0] + ".")
        || !SEGMENT.matcher(parts[1]).matches() || !SEGMENT.matcher(parts[2]).matches()) {
      throw new TamgaCheckoutException.OfflineFileFormatException(
          "The offline proof is not of the form v3.<payload>.<signature>.");
    }
    byte[] signature = decodeBase64Url(parts[2]);
    if (signature.length != EXPECTED_SIGNATURE_LENGTH
        || !keys.verifiesWithAnyKey(parts[1].getBytes(StandardCharsets.US_ASCII), signature,
            MlDsa87.Context.OFFLINE_PROOF)) {
      throw new TamgaCheckoutException.SignatureVerificationException(keys.keyIds());
    }

    JsonNode payload = parsePayload(parts[1]);
    if (payload.path("v").asInt(0) != PROOF_VERSION) {
      throw new TamgaCheckoutException.UnsupportedAlgorithmException(
          "Unsupported offline proof version.");
    }
    requireEquals(payload.path("account").path("id"), expected.accountId, "account");
    requireEquals(payload.path("machine").path("id"), expected.machineId, "machine");
    if (!expected.fingerprint.equals(text(payload.path("machine").path("fingerprint")))) {
      throw new TamgaCheckoutException.FingerprintMismatchException();
    }
    JsonNode license = payload.path("license");
    if (expected.licenseId != null && !expected.licenseId.equals(text(license.path("id")))) {
      throw new TamgaCheckoutException.LicenseMismatchException(expected.licenseId,
          text(license.path("id")));
    }
    if (expected.productId != null
        && !expected.productId.equals(text(license.path("product_id")))) {
      throw new TamgaCheckoutException.ProductMismatchException(expected.productId,
          text(license.path("product_id")));
    }
    if (license.path("suspended").asBoolean(false)) {
      throw new TamgaCheckoutException.LicenseSuspendedException();
    }
    JsonNode iatNode = payload.get("iat");
    if (iatNode == null || !iatNode.isIntegralNumber() || !iatNode.canConvertToLong()
        || iatNode.asLong() < 0) {
      throw new TamgaCheckoutException.OfflineFileFormatException(
          "The offline proof carries no issue time.");
    }
    long iat = iatNode.asLong();
    if (iat > nowUnixSeconds + FUTURE_TOLERANCE_SECONDS) {
      throw new TamgaCheckoutException.ProofNotYetValidException(iat, nowUnixSeconds);
    }
    if (!maxAge.equals(UNLIMITED) && nowUnixSeconds - iat > maxAge.getSeconds()) {
      throw new TamgaCheckoutException.ProofTooOldException(iat, nowUnixSeconds);
    }
    if (expected.dataset != null && !datasetEquals(payload.get("dataset"), expected.dataset)) {
      throw new TamgaCheckoutException.ProofMismatchException("dataset");
    }
    return new Verified(payload);
  }

  private static void requireEquals(JsonNode actual, String expected, String what) {
    if (!expected.equals(text(actual))) {
      throw new TamgaCheckoutException.ProofMismatchException(what);
    }
  }

  private static String text(JsonNode node) {
    return node == null || !node.isTextual() ? null : node.asText();
  }

  private static boolean datasetEquals(JsonNode actual, Map<String, Object> expected) {
    JsonNode wanted = TamgaJsonMapper.instance().valueToTree(expected);
    return wanted.equals(actual == null ? TamgaJsonMapper.instance().nullNode() : actual);
  }

  private static JsonNode parsePayload(String segment) {
    try {
      JsonNode node = TamgaJsonMapper.strictReader().readTree(decodeBase64Url(segment));
      if (node == null || !node.isObject()) {
        throw new TamgaCheckoutException.OfflineFileFormatException(
            "The offline proof payload is not a JSON object.");
      }
      return node;
    } catch (IOException e) {
      throw new TamgaCheckoutException.OfflineFileFormatException(
          "The offline proof payload is not valid JSON.", e);
    }
  }

  private static byte[] decodeBase64Url(String segment) {
    try {
      return Base64.getUrlDecoder().decode(segment);
    } catch (IllegalArgumentException e) {
      throw new TamgaCheckoutException.OfflineFileFormatException(
          "The offline proof is not valid base64url.");
    }
  }
}
