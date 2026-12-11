package sh.tamga.sdk.testing;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * <b>Test-only.</b> Builders for the signed JSON payload of a licence file and of a machine file:
 * the minimal valid document the SDK's verifiers accept, with every field overridable.
 *
 * <p>A payload is {@code {"data":{"id","type","attributes":{...}},"meta":{"iat","exp","jti",
 * "kid"}}}. The defaults are a perpetual, unsuspended licence issued now and valid for one day;
 * the identifiers are fixed, readable constants so a test can name them in the options it verifies
 * with. A payload that must be malformed on purpose goes through the raw-JSON overloads of {@link
 * TestFiles} instead.
 *
 * <p>The builders are mutable and not thread-safe; build one per file.
 */
public final class TestPayloads {

  /** The account's product every default payload belongs to. */
  public static final String DEFAULT_PRODUCT_ID = "01936f3e-0000-7000-8000-00000000d001";

  /** The policy every default payload belongs to. */
  public static final String DEFAULT_POLICY_ID = "01936f3e-0000-7000-8000-00000000c001";

  /** The id of the default licence, and the {@code license_id} of a default machine payload. */
  public static final String DEFAULT_LICENSE_ID = "01936f3e-0000-7000-8000-00000000b001";

  /** The id of the default machine. */
  public static final String DEFAULT_MACHINE_ID = "01936f3e-0000-7000-8000-00000000e001";

  /** The licence key of a default licence payload. */
  public static final String DEFAULT_LICENSE_KEY = "TAMGA-TEST-LICENSE-KEY";

  /** The fingerprint of a default machine payload. */
  public static final String DEFAULT_FINGERPRINT = "tamga-test-fingerprint";

  /** The {@code kid} a payload carries when it is built without a signing key to name. */
  static final String PLACEHOLDER_KID = "0000000000000000";

  private static final Duration DEFAULT_VALIDITY = Duration.ofDays(1);

  private static final ObjectMapper JSON = new ObjectMapper();

  private TestPayloads() {
  }

  /** Starts a licence payload with the defaults described on the class. */
  public static LicensePayload license() {
    return new LicensePayload();
  }

  /** Starts a machine payload with the defaults described on the class. */
  public static MachinePayload machine() {
    return new MachinePayload();
  }

  /** The signed {@code meta} claims every file payload carries. */
  private static final class Claims {
    private long issuedAt = Instant.now().getEpochSecond();
    private Long expiresAt = issuedAt + DEFAULT_VALIDITY.getSeconds();
    private String jti = UUID.randomUUID().toString();
    private String kid;

    Map<String, Object> toMap(String defaultKid) {
      Map<String, Object> meta = new LinkedHashMap<>();
      meta.put("iat", issuedAt);
      if (expiresAt != null) {
        meta.put("exp", expiresAt);
      }
      meta.put("jti", jti);
      meta.put("kid", kid != null ? kid : defaultKid);
      return meta;
    }
  }

  /** The licence-resource payload of a {@code .lic} file. */
  public static final class LicensePayload {
    private final Claims claims = new Claims();
    private final Map<String, Object> attributes = new LinkedHashMap<>();
    private String id = DEFAULT_LICENSE_ID;
    private String key = DEFAULT_LICENSE_KEY;
    private String productId = DEFAULT_PRODUCT_ID;
    private String policyId = DEFAULT_POLICY_ID;
    private boolean suspended;
    private Instant expiry;
    private List<String> entitlements = new ArrayList<>();

    private LicensePayload() {
    }

    /** The licence id ({@code data.id}). */
    public LicensePayload id(String value) {
      this.id = value;
      return this;
    }

    /** The licence key ({@code attributes.key}), which an encrypted file derives its key from. */
    public LicensePayload key(String value) {
      this.key = value;
      return this;
    }

    /** The product the licence belongs to. */
    public LicensePayload productId(String value) {
      this.productId = value;
      return this;
    }

    /** The policy the licence was issued under. */
    public LicensePayload policyId(String value) {
      this.policyId = value;
      return this;
    }

    /** Whether the licence is suspended. */
    public LicensePayload suspended(boolean value) {
      this.suspended = value;
      return this;
    }

    /** The licence's own expiry ({@code attributes.expiry}); {@code null} is perpetual. */
    public LicensePayload expiry(Instant value) {
      this.expiry = value;
      return this;
    }

    /** The entitlement codes the licence carries. */
    public LicensePayload entitlements(Collection<String> codes) {
      this.entitlements = new ArrayList<>(codes);
      return this;
    }

    /** The entitlement codes the licence carries. */
    public LicensePayload entitlements(String... codes) {
      return entitlements(Arrays.asList(codes));
    }

    /**
     * Sets any other attribute (for instance {@code name}, {@code status}, {@code metadata}),
     * replacing a default of the same name; the value is serialised as JSON as given.
     */
    public LicensePayload attribute(String name, Object value) {
      this.attributes.put(name, value);
      return this;
    }

    /** The file's signed issued-at claim ({@code meta.iat}), Unix seconds. */
    public LicensePayload issuedAt(long unixSeconds) {
      this.claims.issuedAt = unixSeconds;
      return this;
    }

    /** The file's signed expiry claim ({@code meta.exp}), Unix seconds; {@code null} omits it. */
    public LicensePayload expiresAt(Long unixSeconds) {
      this.claims.expiresAt = unixSeconds;
      return this;
    }

    /** The file's {@code meta.jti}. */
    public LicensePayload jti(String value) {
      this.claims.jti = value;
      return this;
    }

    /**
     * The file's {@code meta.kid}. Left unset, a file builder fills in the {@code kid} of the key
     * it signs with, as the server does.
     */
    public LicensePayload kid(String value) {
      this.claims.kid = value;
      return this;
    }

    /** The licence key this payload carries, for building the encrypted file around it. */
    String licenseKey() {
      return key;
    }

    /** The payload as compact UTF-8 JSON, naming a placeholder key id unless {@link #kid} is set. */
    public byte[] toJson() {
      return toJson(PLACEHOLDER_KID);
    }

    byte[] toJson(String defaultKid) {
      Map<String, Object> attrs = new LinkedHashMap<>();
      attrs.put("key", key);
      attrs.put("suspended", suspended);
      attrs.put("policy_id", policyId);
      attrs.put("product_id", productId);
      if (expiry != null) {
        attrs.put("expiry", expiry.toString());
      }
      attrs.put("entitlements", entitlements);
      attrs.putAll(attributes);
      return write(id, "licenses", attrs, claims.toMap(defaultKid));
    }
  }

  /** The machine-resource payload of a {@code .machine} file. */
  public static final class MachinePayload {
    private final Claims claims = new Claims();
    private final Map<String, Object> attributes = new LinkedHashMap<>();
    private String id = DEFAULT_MACHINE_ID;
    private String fingerprint = DEFAULT_FINGERPRINT;
    private String licenseId = DEFAULT_LICENSE_ID;
    private String policyId = DEFAULT_POLICY_ID;
    private String heartbeatStatus = "NOT_STARTED";

    private MachinePayload() {
    }

    /** The machine id ({@code data.id}). */
    public MachinePayload id(String value) {
      this.id = value;
      return this;
    }

    /** The machine's fingerprint, which an encrypted file derives its key from. */
    public MachinePayload fingerprint(String value) {
      this.fingerprint = value;
      return this;
    }

    /** The licence the machine is activated against ({@code attributes.license_id}). */
    public MachinePayload licenseId(String value) {
      this.licenseId = value;
      return this;
    }

    /** The policy of the licence ({@code attributes.policy_id}). */
    public MachinePayload policyId(String value) {
      this.policyId = value;
      return this;
    }

    /** The heartbeat status wire value, for instance {@code ALIVE}. */
    public MachinePayload heartbeatStatus(String value) {
      this.heartbeatStatus = value;
      return this;
    }

    /**
     * Sets any other attribute (for instance {@code name}, {@code platform}, {@code metadata}),
     * replacing a default of the same name; the value is serialised as JSON as given.
     */
    public MachinePayload attribute(String name, Object value) {
      this.attributes.put(name, value);
      return this;
    }

    /** The file's signed issued-at claim ({@code meta.iat}), Unix seconds. */
    public MachinePayload issuedAt(long unixSeconds) {
      this.claims.issuedAt = unixSeconds;
      return this;
    }

    /** The file's signed expiry claim ({@code meta.exp}), Unix seconds; {@code null} omits it. */
    public MachinePayload expiresAt(Long unixSeconds) {
      this.claims.expiresAt = unixSeconds;
      return this;
    }

    /** The file's {@code meta.jti}. */
    public MachinePayload jti(String value) {
      this.claims.jti = value;
      return this;
    }

    /**
     * The file's {@code meta.kid}. Left unset, a file builder fills in the {@code kid} of the key
     * it signs with, as the server does.
     */
    public MachinePayload kid(String value) {
      this.claims.kid = value;
      return this;
    }

    /** The fingerprint this payload carries, for building the encrypted file around it. */
    String fingerprintValue() {
      return fingerprint;
    }

    /** The payload as compact UTF-8 JSON, naming a placeholder key id unless {@link #kid} is set. */
    public byte[] toJson() {
      return toJson(PLACEHOLDER_KID);
    }

    byte[] toJson(String defaultKid) {
      Map<String, Object> attrs = new LinkedHashMap<>();
      attrs.put("fingerprint", fingerprint);
      attrs.put("heartbeat_status", heartbeatStatus);
      attrs.put("license_id", licenseId);
      attrs.put("policy_id", policyId);
      attrs.putAll(attributes);
      return write(id, "machines", attrs, claims.toMap(defaultKid));
    }
  }

  private static byte[] write(String id, String type, Map<String, Object> attributes,
      Map<String, Object> meta) {
    Map<String, Object> resource = new LinkedHashMap<>();
    resource.put("id", id);
    resource.put("type", type);
    resource.put("attributes", attributes);
    Map<String, Object> root = new LinkedHashMap<>();
    root.put("data", resource);
    root.put("meta", meta);
    return toJson(root);
  }

  /** Compact UTF-8 JSON of {@code value}. */
  static byte[] toJson(Object value) {
    try {
      return JSON.writeValueAsString(value).getBytes(StandardCharsets.UTF_8);
    } catch (JsonProcessingException e) {
      throw new IllegalArgumentException("The value cannot be serialised as JSON.", e);
    }
  }
}
