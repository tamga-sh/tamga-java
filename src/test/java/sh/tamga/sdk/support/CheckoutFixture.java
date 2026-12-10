package sh.tamga.sdk.support;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import sh.tamga.sdk.crypto.AesGcm;
import sh.tamga.sdk.crypto.MlDsa87;

/**
 * Test-only helpers for building real, correctly-shaped PEM-wrapped checkout certificates ({@code
 * .lic}/{@code .machine} file bodies) -- signs with a throwaway {@link MlDsaKey} and this SDK's
 * own AES-GCM. These exercise the parsing/decrypt WIRING in {@code LicenseFile}/{@code
 * MachineFile} across combinations the server vectors do not enumerate; the crypto primitives
 * themselves are tested directly (see {@code MlDsa87Test}).
 *
 * <p><b>These are not evidence that the wire format is understood correctly</b> -- a file this
 * repo encodes reproduces whatever this repo believes the format to be, which is exactly how a
 * misread format survived here for two years. Only the server-produced vectors in {@code
 * src/test/resources/vectors} and {@code machine-file-fixtures} can prove that.
 */
public final class CheckoutFixture {

  /** The product and policy every license payload built here belongs to. */
  public static final String PRODUCT_ID = "01936f3e-0000-7000-8000-00000000d001";
  public static final String POLICY_ID = "01936f3e-0000-7000-8000-00000000c001";
  /** The license every machine payload built here belongs to. */
  public static final String LICENSE_ID = "01936f3e-0000-7000-8000-00000000b001";

  /**
   * The signed ids a machine file has carried since the server added them (2026-09-06). Every
   * machine payload built here has them; the server-minted fixtures under
   * {@code machine-file-fixtures} do not and are only used through a test seam.
   */
  private static final String MACHINE_IDS = "\"license_id\":\"" + LICENSE_ID
      + "\",\"policy_id\":\"" + POLICY_ID + "\"";

  private static final SecureRandom RANDOM = new SecureRandom();

  private CheckoutFixture() {
  }

  /**
   * Builds a base64 {@code enc} payload for a plain (unencrypted) file: base64 of the raw JSON
   * bytes.
   */
  public static String plainEnc(byte[] json) {
    return Base64.getEncoder().encodeToString(json);
  }

  /**
   * Builds an {@code enc} payload for an encrypted <b>license</b> file: base64 of a single
   * {@code nonce || ciphertext || tag} blob.
   *
   * <p>Not interchangeable with {@link #machineEncryptedEnc}. The server encrypts the two file
   * types through different code paths that frame the result differently -- see {@code
   * EncryptedPayloadDecryptor}.
   */
  public static String encryptedEnc(byte[] json, byte[] key) {
    byte[] nonce = randomBytes(AesGcm.NONCE_LENGTH);
    AesGcm.SealedData sealed = AesGcm.seal(key, nonce, json);
    byte[] ciphertext = sealed.ciphertext();
    byte[] tag = sealed.tag();
    byte[] combined = new byte[nonce.length + ciphertext.length + tag.length];
    System.arraycopy(nonce, 0, combined, 0, nonce.length);
    System.arraycopy(ciphertext, 0, combined, nonce.length, ciphertext.length);
    System.arraycopy(tag, 0, combined, nonce.length + ciphertext.length, tag.length);
    return Base64.getEncoder().encodeToString(combined);
  }

  /**
   * Builds an {@code enc} payload for an encrypted <b>machine</b> file:
   * {@code "<nonce_b64>.<ciphertext_b64>"}, the two halves base64-encoded independently.
   */
  public static String machineEncryptedEnc(byte[] json, byte[] key) {
    byte[] nonce = randomBytes(AesGcm.NONCE_LENGTH);
    AesGcm.SealedData sealed = AesGcm.seal(key, nonce, json);
    byte[] ciphertext = sealed.ciphertext();
    byte[] tag = sealed.tag();
    byte[] ciphertextAndTag = new byte[ciphertext.length + tag.length];
    System.arraycopy(ciphertext, 0, ciphertextAndTag, 0, ciphertext.length);
    System.arraycopy(tag, 0, ciphertextAndTag, ciphertext.length, tag.length);
    return Base64.getEncoder().encodeToString(nonce) + "."
        + Base64.getEncoder().encodeToString(ciphertextAndTag);
  }

  /**
   * Signs a licence file's {@code enc} STRING bytes (not decoded bytes) with ML-DSA-87 under the
   * context {@code tamga/license-file/v1}, matching the real wire contract. The result is standard
   * base64 of the 4627-byte signature.
   */
  public static String signLicense(String enc, MlDsaKey key) {
    return key.signBase64(enc, MlDsa87.Context.LICENSE_FILE);
  }

  /** As {@link #signLicense}, for a machine file: context {@code tamga/machine-file/v1}. */
  public static String signMachine(String enc, MlDsaKey key) {
    return key.signBase64(enc, MlDsa87.Context.MACHINE_FILE);
  }

  /** The {@code alg} string of a plain or encrypted file. */
  public static String alg(boolean encrypted) {
    return encrypted ? "aes-256-gcm+ml-dsa-87" : "base64+ml-dsa-87";
  }

  /** {@code wrapInPem} pre-bound to {@code .lic} file markers. */
  public static String wrapLicensePem(String enc, String sig, String alg) {
    return wrapInPem(enc, sig, alg, "-----BEGIN LICENSE FILE-----", "-----END LICENSE FILE-----");
  }

  /** {@code wrapInPem} pre-bound to {@code .machine} file markers. */
  public static String wrapMachinePem(String enc, String sig, String alg) {
    return wrapInPem(enc, sig, alg, "-----BEGIN MACHINE FILE-----", "-----END MACHINE FILE-----");
  }

  private static String wrapInPem(String enc, String sig, String alg, String beginMarker,
      String endMarker) {
    String json = "{\"enc\":\"" + enc + "\",\"sig\":\"" + sig + "\",\"alg\":\"" + alg + "\"}";
    String body = Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    return beginMarker + "\n" + body + "\n" + endMarker;
  }

  /** A minimal, valid {@code {"data": {...}}} license-resource JSON payload. */
  public static byte[] licensePayloadJson(String key) {
    return licensePayloadJson(key, null);
  }

  /**
   * As {@link #licensePayloadJson(String)}, with an {@code exp} claim.
   *
   * <p>Format v2 puts the claims inside the signed bytes; a payload without them is a v1 file and
   * no longer verifies. {@code exp} is omitted when {@code null}, matching a checkout made without
   * a {@code ttl}.
   */
  public static byte[] licensePayloadJson(String key, Long exp) {
    return licensePayloadJson(key, exp, "test-kid");
  }

  /**
   * As {@link #licensePayloadJson(String, Long)}, naming the signing key the file claims.
   *
   * <p>Verification never reads the {@code kid} claim of a file no trusted key verifies, and the
   * rotation tests prove it by controlling the claim. {@code kid} is inserted into the JSON text
   * as given, so JSON escapes such as {@code \\r\\n} reach the parsed value. Pass {@code null} to
   * omit the claim entirely.
   */
  public static byte[] licensePayloadJson(String key, Long exp, String kid) {
    String expField = exp == null ? "" : ",\"exp\":" + exp;
    String kidField = kid == null ? "" : ",\"kid\":\"" + kid + "\"";
    String json = "{\"data\":{\"id\":\"lic_123\",\"type\":\"licenses\",\"attributes\":{"
        + "\"key\":\"" + key + "\",\"suspended\":false,"
        + "\"policy_id\":\"" + POLICY_ID + "\",\"product_id\":\"" + PRODUCT_ID + "\"}},"
        + "\"meta\":{\"iat\":1767225600,\"jti\":\"test-jti\""
        + kidField + expField + "}}";
    return json.getBytes(StandardCharsets.UTF_8);
  }

  /**
   * A {@code {"data": {...}}} license-resource payload exercising every field {@code License}
   * models, including timestamps and metadata.
   */
  public static byte[] fullLicensePayloadJson(String key) {
    String json = "{\"data\":{\"id\":\"lic_123\",\"type\":\"licenses\",\"attributes\":{"
        + "\"key\":\"" + key + "\",\"suspended\":false,"
        + "\"policy_id\":\"" + POLICY_ID + "\",\"product_id\":\"" + PRODUCT_ID + "\","
        + "\"expiry\":\"2027-01-01T00:00:00Z\","
        + "\"last_validated_at\":\"2026-08-01T12:00:00.500Z\","
        + "\"last_check_in_at\":\"2026-07-15T09:30:00Z\","
        + "\"metadata\":{\"seats\":5,\"tier\":\"pro\",\"trial\":false,\"note\":null}}},"
        + "\"meta\":{\"iat\":1767225600,\"jti\":\"test-jti\",\"kid\":\"test-kid\"}}";
    return json.getBytes(StandardCharsets.UTF_8);
  }

  /** A minimal, valid machine-resource payload with no {@code exp} -- a TTL-less checkout. */
  public static byte[] machinePayloadJson(String fingerprint) {
    return machinePayloadJson(fingerprint, null);
  }

  /**
   * As {@link #machinePayloadJson(String)}, with an {@code exp} claim.
   *
   * <p>Machine files carry the same signed {@code meta} claims license files do. {@code exp} is
   * omitted when {@code null}, matching a checkout made without a {@code ttl} -- a file that
   * legitimately never expires.
   */
  public static byte[] machinePayloadJson(String fingerprint, Long exp) {
    return machinePayloadJson(fingerprint, exp, "test-kid");
  }

  /** As {@link #machinePayloadJson(String, Long)}, naming the signing key the file claims. */
  public static byte[] machinePayloadJson(String fingerprint, Long exp, String kid) {
    String json = "{\"data\":{\"id\":\"mach_123\",\"type\":\"machines\",\"attributes\":{"
        + "\"fingerprint\":\"" + fingerprint + "\",\"heartbeat_status\":\"NOT_STARTED\","
        + MACHINE_IDS + "}},"
        + machineMeta(exp, kid) + "}";
    return json.getBytes(StandardCharsets.UTF_8);
  }

  /**
   * A machine-resource payload exercising every field {@code Machine} models, including timestamps
   * and metadata.
   */
  public static byte[] fullMachinePayloadJson(String fingerprint) {
    String json = "{\"data\":{\"id\":\"mach_123\",\"type\":\"machines\",\"attributes\":{"
        + "\"fingerprint\":\"" + fingerprint + "\",\"name\":\"build-server-01\","
        + "\"platform\":\"linux-x86_64\",\"heartbeat_status\":\"ALIVE\","
        + "\"last_heartbeat_at\":\"2026-08-01T12:00:00.500Z\","
        + "\"last_check_out_at\":\"2026-07-15T09:30:00Z\","
        + "\"metadata\":{\"region\":\"eu-west-1\",\"cores\":8,\"gpu\":false},"
        + MACHINE_IDS + "}},"
        + machineMeta(null, "test-kid") + "}";
    return json.getBytes(StandardCharsets.UTF_8);
  }

  private static String machineMeta(Long exp, String kid) {
    String expField = exp == null ? "" : ",\"exp\":" + exp;
    String kidField = kid == null ? "" : ",\"kid\":\"" + kid + "\"";
    return "\"meta\":{\"iat\":1767225600,\"jti\":\"test-jti\""
        + kidField + expField + "}";
  }

  private static byte[] randomBytes(int length) {
    byte[] bytes = new byte[length];
    RANDOM.nextBytes(bytes);
    return bytes;
  }
}
