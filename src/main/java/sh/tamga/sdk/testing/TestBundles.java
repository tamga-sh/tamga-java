package sh.tamga.sdk.testing;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.offline.OfflineRequest;
import sh.tamga.sdk.offline.RequestKind;

/**
 * <b>Test-only.</b> Builds {@code .tamga} offline bundles: the PEM envelope around a signed
 * payload that carries an encrypted licence file and an encrypted machine file, in the format the
 * server issues, so an application can drive {@link sh.tamga.sdk.offline.OfflineActivator} in its
 * own tests without a server.
 *
 * <p>The defaults make a coherent bundle: the two inner files agree with the envelope on the
 * licence, machine, issued-at and expiry, and are sealed with the same licence key and
 * fingerprint. Every member can be overridden, which is how a test builds a bundle that is wrong
 * on purpose; {@link #signedPayload} signs a payload exactly as given.
 *
 * <p>Use {@link Builder#answering(OfflineRequest)} to make the bundle answer a request an activator
 * created.
 */
public final class TestBundles {

  /** The account a default bundle belongs to. */
  public static final String DEFAULT_ACCOUNT_ID = "01936f3e-0000-7000-8000-00000000a001";

  private static final String PEM_HEADER = "-----BEGIN TAMGA OFFLINE BUNDLE-----";
  private static final String PEM_FOOTER = "-----END TAMGA OFFLINE BUNDLE-----";
  private static final String ALG = "base64+ml-dsa-87";
  private static final long DEFAULT_VALIDITY_SECONDS = 30L * 24 * 60 * 60;
  private static final SecureRandom RANDOM = new SecureRandom();

  private TestBundles() {
  }

  /** Starts a bundle signed by {@code signer}. */
  public static Builder builder(TestSigningKey signer) {
    return new Builder(signer);
  }

  /**
   * Signs {@code payloadJson} as the bundle's payload without reading it, and wraps it in the
   * envelope: the way to build a bundle whose payload is malformed on purpose.
   */
  public static String signedPayload(TestSigningKey signer, byte[] payloadJson) {
    String enc = Base64.getEncoder().encodeToString(payloadJson);
    byte[] signature = signer.sign(enc.getBytes(StandardCharsets.UTF_8),
        MlDsa87.Context.OFFLINE_BUNDLE);
    return envelope(enc, Base64.getEncoder().encodeToString(signature), ALG);
  }

  /** The PEM envelope around {@code enc}, {@code sig} and {@code alg} exactly as given. */
  public static String envelope(String enc, String sig, String alg) {
    Map<String, Object> envelope = new LinkedHashMap<>();
    envelope.put("enc", enc);
    envelope.put("sig", sig);
    envelope.put("alg", alg);
    String body = Base64.getEncoder().encodeToString(TestPayloads.toJson(envelope));
    return PEM_HEADER + "\n" + body + "\n" + PEM_FOOTER + "\n";
  }

  /** Builds a {@link TestBundles} bundle. */
  public static final class Builder {
    private final TestSigningKey signer;
    private RequestKind kind = RequestKind.ACTIVATE;
    private String accountId = DEFAULT_ACCOUNT_ID;
    private String productId = TestPayloads.DEFAULT_PRODUCT_ID;
    private String licenseId = TestPayloads.DEFAULT_LICENSE_ID;
    private String machineId = TestPayloads.DEFAULT_MACHINE_ID;
    private String fingerprint = TestPayloads.DEFAULT_FINGERPRINT;
    private String licenseKey = TestPayloads.DEFAULT_LICENSE_KEY;
    private String requestNonce = freshNonce();
    private String requestDigest =
        "0000000000000000000000000000000000000000000000000000000000000000";
    private long issuedAt = System.currentTimeMillis() / 1000L;
    private Long expiresAt = issuedAt + DEFAULT_VALIDITY_SECONDS;
    private String jti = UUID.randomUUID().toString();
    private String kid;
    private String licenseFile;
    private String machineFile;
    private boolean expirySet;

    private Builder(TestSigningKey signer) {
      this.signer = signer;
    }

    /** Makes the bundle answer {@code request}: its kind, nonce and digest. */
    public Builder answering(OfflineRequest request) {
      this.kind = request.kind();
      this.requestNonce = request.nonce();
      this.requestDigest = request.digest();
      return this;
    }

    /** {@code activate} or {@code renew}. */
    public Builder kind(RequestKind value) {
      this.kind = value;
      return this;
    }

    /** The account id. */
    public Builder accountId(String value) {
      this.accountId = value;
      return this;
    }

    /** The product id, in the envelope and in the licence file. */
    public Builder productId(String value) {
      this.productId = value;
      return this;
    }

    /** The licence id, in the envelope, the licence file and the machine file. */
    public Builder licenseId(String value) {
      this.licenseId = value;
      return this;
    }

    /** The machine id, in the envelope and the machine file. */
    public Builder machineId(String value) {
      this.machineId = value;
      return this;
    }

    /** The fingerprint, in the envelope and the machine file's key. */
    public Builder fingerprint(String value) {
      this.fingerprint = value;
      return this;
    }

    /** The licence key the inner files are sealed with. */
    public Builder licenseKey(String value) {
      this.licenseKey = value;
      return this;
    }

    /** The nonce of the request this bundle answers. */
    public Builder requestNonce(String value) {
      this.requestNonce = value;
      return this;
    }

    /** The digest of the request this bundle answers. */
    public Builder requestDigest(String value) {
      this.requestDigest = value;
      return this;
    }

    /** The issued-at of the envelope and of both files; moves the default expiry with it. */
    public Builder issuedAt(long unixSeconds) {
      this.issuedAt = unixSeconds;
      if (!expirySet) {
        this.expiresAt = unixSeconds + DEFAULT_VALIDITY_SECONDS;
      }
      return this;
    }

    /** The expiry of the envelope and of both files; {@code null} for none. */
    public Builder expiresAt(Long unixSeconds) {
      this.expiresAt = unixSeconds;
      this.expirySet = true;
      return this;
    }

    /** The bundle's id, in {@code meta.jti} and {@code data.id}. */
    public Builder jti(String value) {
      this.jti = value;
      return this;
    }

    /** The {@code meta.kid}; default the signer's. */
    public Builder kid(String value) {
      this.kid = value;
      return this;
    }

    /** A licence file to carry instead of the default one. */
    public Builder licenseFile(String value) {
      this.licenseFile = value;
      return this;
    }

    /** A machine file to carry instead of the default one. */
    public Builder machineFile(String value) {
      this.machineFile = value;
      return this;
    }

    /** The signed PEM bundle. */
    public String build() {
      Map<String, Object> attributes = new LinkedHashMap<>();
      attributes.put("kind", kind.wireName());
      attributes.put("account_id", accountId);
      attributes.put("product_id", productId);
      attributes.put("license_id", licenseId);
      attributes.put("machine_id", machineId);
      attributes.put("fingerprint", fingerprint);
      attributes.put("request_nonce", requestNonce);
      attributes.put("request_digest", requestDigest);
      attributes.put("license_file", licenseFile != null ? licenseFile : defaultLicenseFile());
      attributes.put("machine_file", machineFile != null ? machineFile : defaultMachineFile());
      Map<String, Object> data = new LinkedHashMap<>();
      data.put("type", "offline-bundles");
      data.put("id", jti);
      data.put("attributes", attributes);
      Map<String, Object> meta = new LinkedHashMap<>();
      meta.put("iat", issuedAt);
      if (expiresAt != null) {
        meta.put("exp", expiresAt);
      }
      meta.put("jti", jti);
      meta.put("kid", kid != null ? kid : signer.keyId());
      Map<String, Object> payload = new LinkedHashMap<>();
      payload.put("data", data);
      payload.put("meta", meta);
      return signedPayload(signer, TestPayloads.toJson(payload));
    }

    private String defaultLicenseFile() {
      return TestFiles.encryptedLicenseFile(signer, TestPayloads.license().id(licenseId)
          .key(licenseKey).productId(productId).issuedAt(issuedAt).expiresAt(expiresAt));
    }

    private String defaultMachineFile() {
      return TestFiles.encryptedMachineFile(signer, TestPayloads.machine().id(machineId)
          .licenseId(licenseId).fingerprint(fingerprint).issuedAt(issuedAt).expiresAt(expiresAt),
          licenseKey);
    }

    private static String freshNonce() {
      byte[] bytes = new byte[32];
      RANDOM.nextBytes(bytes);
      return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
  }
}
