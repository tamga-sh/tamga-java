package sh.tamga.sdk.testing;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import sh.tamga.sdk.crypto.MlDsa87;

/**
 * <b>Test-only.</b> Builds {@code v3.} offline proofs the way the server does:
 * {@code v3.<payload>.<signature>}, where the payload is base64url (no padding) of the compact
 * JSON claims and the signature is base64url of an ML-DSA-87 signature over the ASCII bytes of the
 * payload segment, under the context {@code tamga/offline-proof/v3}.
 */
public final class TestProofs {

  private static final DateTimeFormatter MILLIS_UTC =
      DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

  private TestProofs() {
  }

  /** A proof for {@code claims}, signed by {@code signer}. */
  public static String proofV3(TestSigningKey signer, Claims claims) {
    return proofV3(signer, claims.toJson(signer.keyId()));
  }

  /**
   * A proof around the payload JSON exactly as given, signed without being read -- the way to
   * build one that is malformed on purpose.
   */
  public static String proofV3(TestSigningKey signer, byte[] payloadJson) {
    return sign(signer, MlDsa87.Context.OFFLINE_PROOF.bytes(), payloadJson);
  }

  /** The context-taking core: the negative tests sign under a context the format never uses. */
  static String sign(TestSigningKey signer, byte[] context, byte[] payloadJson) {
    String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(payloadJson);
    byte[] signature =
        signer.signWithRawContext(payload.getBytes(StandardCharsets.US_ASCII), context);
    return "v3." + payload + "."
        + Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
  }

  /**
   * The claims of a proof: who it was issued for and when. The defaults describe an active,
   * perpetual licence, issued now, with an empty dataset; the identifiers match {@link
   * TestPayloads}'s defaults.
   */
  public static final class Claims {
    private String accountId = "01936f3e-0000-7000-8000-00000000a001";
    private String licenseId = TestPayloads.DEFAULT_LICENSE_ID;
    private String policyId = TestPayloads.DEFAULT_POLICY_ID;
    private String productId = TestPayloads.DEFAULT_PRODUCT_ID;
    private String status = "ACTIVE";
    private Instant licenseExpiry;
    private boolean suspended;
    private String machineId = TestPayloads.DEFAULT_MACHINE_ID;
    private String fingerprint = TestPayloads.DEFAULT_FINGERPRINT;
    private long issuedAt = Instant.now().getEpochSecond();
    private String kid;
    private Map<String, Object> dataset = new LinkedHashMap<>();

    /** Starts a claim set with the defaults described on the class. */
    public Claims() {
    }

    /** The account the proof was issued for. */
    public Claims accountId(String value) {
      this.accountId = value;
      return this;
    }

    /** The licence id. */
    public Claims licenseId(String value) {
      this.licenseId = value;
      return this;
    }

    /** The licence's policy id. */
    public Claims policyId(String value) {
      this.policyId = value;
      return this;
    }

    /** The licence's product id. */
    public Claims productId(String value) {
      this.productId = value;
      return this;
    }

    /** The licence status wire value, for instance {@code ACTIVE}. */
    public Claims status(String value) {
      this.status = value;
      return this;
    }

    /** The licence's expiry; {@code null} is perpetual. Rendered as RFC 3339 with milliseconds. */
    public Claims licenseExpiry(Instant value) {
      this.licenseExpiry = value;
      return this;
    }

    /** Whether the licence is suspended. */
    public Claims suspended(boolean value) {
      this.suspended = value;
      return this;
    }

    /** The machine id. */
    public Claims machineId(String value) {
      this.machineId = value;
      return this;
    }

    /** The machine's fingerprint. */
    public Claims fingerprint(String value) {
      this.fingerprint = value;
      return this;
    }

    /** The proof's issue time, Unix seconds. */
    public Claims issuedAt(long unixSeconds) {
      this.issuedAt = unixSeconds;
      return this;
    }

    /**
     * The {@code kid} claim. Left unset, {@link TestProofs#proofV3(TestSigningKey, Claims)} fills
     * in the signing key's, as the server does.
     */
    public Claims kid(String value) {
      this.kid = value;
      return this;
    }

    /** The caller-supplied dataset the proof binds (for instance a verifier nonce). */
    public Claims dataset(Map<String, Object> value) {
      this.dataset = new LinkedHashMap<>(value);
      return this;
    }

    byte[] toJson(String defaultKid) {
      Map<String, Object> account = new LinkedHashMap<>();
      account.put("id", accountId);
      Map<String, Object> license = new LinkedHashMap<>();
      license.put("id", licenseId);
      license.put("policy_id", policyId);
      license.put("product_id", productId);
      license.put("status", status);
      license.put("expiry", licenseExpiry == null ? null : MILLIS_UTC.format(licenseExpiry));
      license.put("suspended", suspended);
      Map<String, Object> machine = new LinkedHashMap<>();
      machine.put("id", machineId);
      machine.put("fingerprint", fingerprint);
      // The server's wire order: v, iat, kid, account, license, machine, dataset.
      Map<String, Object> root = new LinkedHashMap<>();
      root.put("v", 3);
      root.put("iat", issuedAt);
      root.put("kid", kid != null ? kid : defaultKid);
      root.put("account", account);
      root.put("license", license);
      root.put("machine", machine);
      root.put("dataset", dataset);
      return TestPayloads.toJson(root);
    }
  }
}
