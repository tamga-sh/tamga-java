package sh.tamga.sdk.support;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.crypto.Hkdf;

/**
 * Builds signed {@code .lic} and {@code .machine} files with every payload field under test's
 * control, signed by a key the test owns -- the wire format is exercised, the server is not.
 */
public final class OfflineFiles {

  public static final String LICENSE_KEY = "TAMGA-OFFLINE-TEST-KEY";
  public static final String FINGERPRINT = "fp-offline-test";
  public static final String LICENSE_ID = "01936f3e-0000-7000-8000-00000000b001";
  public static final String PRODUCT_ID = "01936f3e-0000-7000-8000-00000000d001";
  public static final String OTHER_PRODUCT_ID = "01936f3e-0000-7000-8000-00000000d999";
  public static final String POLICY_ID = "01936f3e-0000-7000-8000-00000000c001";
  public static final String OTHER_POLICY_ID = "01936f3e-0000-7000-8000-00000000c999";
  /** The instant every default payload is issued at: 2026-01-01T00:00:00Z. */
  public static final long ISSUED_AT = 1_767_225_600L;

  private static final ObjectMapper JSON = new ObjectMapper();
  private static final SecureRandom RANDOM = new SecureRandom();

  private OfflineFiles() {
  }

  /** Returns a fresh random Ed25519 signing key. */
  public static Ed25519PrivateKeyParameters newSigningKey() {
    return new Ed25519PrivateKeyParameters(RANDOM);
  }

  /** Returns the key set that trusts exactly the public halves of {@code keys}. */
  public static SigningKeySet keySetOf(Ed25519PrivateKeyParameters... keys) {
    String[] encoded = new String[keys.length];
    for (int i = 0; i < keys.length; i++) {
      encoded[i] = Base64.getEncoder().encodeToString(keys[i].generatePublicKey().getEncoded());
    }
    return SigningKeySet.ofPublicKeys(encoded);
  }

  /** Attributes a license file carries, with the always-signed ids filled in. */
  public static Map<String, Object> licenseAttributes() {
    Map<String, Object> attrs = new LinkedHashMap<>();
    attrs.put("key", LICENSE_KEY);
    attrs.put("suspended", false);
    attrs.put("policy_id", POLICY_ID);
    attrs.put("product_id", PRODUCT_ID);
    return attrs;
  }

  /** Attributes a machine file carries, with the license and policy ids filled in. */
  public static Map<String, Object> machineAttributes() {
    Map<String, Object> attrs = new LinkedHashMap<>();
    attrs.put("fingerprint", FINGERPRINT);
    attrs.put("heartbeat_status", "NOT_STARTED");
    attrs.put("license_id", LICENSE_ID);
    attrs.put("policy_id", POLICY_ID);
    return attrs;
  }

  /** Builds a signed-payload JSON document: a {@code data} resource and the {@code meta} claims. */
  public static byte[] payload(String resourceId, String type, Map<String, Object> attributes,
      long iat, Long exp) {
    Map<String, Object> resource = new LinkedHashMap<>();
    resource.put("id", resourceId);
    resource.put("type", type);
    resource.put("attributes", attributes);
    Map<String, Object> meta = new LinkedHashMap<>();
    meta.put("iat", iat);
    meta.put("jti", "test-jti");
    meta.put("kid", "test-kid");
    if (exp != null) {
      meta.put("exp", exp);
    }
    Map<String, Object> root = new LinkedHashMap<>();
    root.put("data", resource);
    root.put("meta", meta);
    try {
      return JSON.writeValueAsBytes(root);
    } catch (JsonProcessingException e) {
      throw new IllegalStateException(e);
    }
  }

  /** A license file; plain, or encrypted under {@link #LICENSE_KEY}. */
  public static String licensePem(Ed25519PrivateKeyParameters signer, Map<String, Object> attrs,
      long iat, Long exp, boolean encrypted) {
    byte[] json = payload(LICENSE_ID, "licenses", attrs, iat, exp);
    String enc = encrypted
        ? CheckoutFixture.encryptedEnc(json, Hkdf.deriveLicenseFileKey(LICENSE_KEY))
        : CheckoutFixture.plainEnc(json);
    return CheckoutFixture.wrapLicensePem(enc, CheckoutFixture.ed25519Sign(enc, signer),
        encrypted ? "aes-256-gcm+ed25519+v2" : "base64+ed25519+v2");
  }

  /** A machine file; plain, or encrypted under {@link #LICENSE_KEY} and {@link #FINGERPRINT}. */
  public static String machinePem(Ed25519PrivateKeyParameters signer, Map<String, Object> attrs,
      long iat, Long exp, boolean encrypted) {
    byte[] json = payload("01936f3e-0000-7000-8000-00000000e001", "machines", attrs, iat, exp);
    String enc = encrypted
        ? CheckoutFixture.machineEncryptedEnc(json,
            Hkdf.deriveMachineFileKey(LICENSE_KEY, FINGERPRINT))
        : CheckoutFixture.plainEnc(json);
    return CheckoutFixture.wrapMachinePem(enc, CheckoutFixture.ed25519Sign(enc, signer),
        encrypted ? "aes-256-gcm+ed25519+v2" : "base64+ed25519+v2");
  }

  /** A plain {@code .lic} wrapping an arbitrary signed payload, for malformed-payload tests. */
  public static String plainPemOf(String payloadJson, Ed25519PrivateKeyParameters signer) {
    String enc = CheckoutFixture.plainEnc(utf8(payloadJson));
    return CheckoutFixture.wrapLicensePem(enc, CheckoutFixture.ed25519Sign(enc, signer),
        "base64+ed25519+v2");
  }

  /** Returns the codes as a list. */
  public static List<String> codes(String... codes) {
    return Arrays.asList(codes);
  }

  /** Returns the UTF-8 bytes of {@code text}. */
  public static byte[] utf8(String text) {
    return text.getBytes(StandardCharsets.UTF_8);
  }
}
