package sh.tamga.sdk.model;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A license resource, flattened from the JSON:API {@code data.id} + {@code data.attributes} shape
 * for ergonomic use.
 *
 * <p>The same type serves two paths: the subset embedded in a checked-out {@code .lic} file
 * ({@code sh.tamga.sdk.checkout.LicenseFile}) and the full resource returned by the validation and
 * check-in endpoints. A field the current path does not carry is simply {@code null} or zero --
 * an offline file, for instance, carries no {@code status} or {@code machines_count}.
 *
 * <p>The owning product, policy, owner, group and environment ids are flat attributes of the
 * resource ({@link #productId()}, {@link #policyId()}, ...), not a {@code relationships} object.
 * A {@code .lic} file always signs {@code product_id} and {@code policy_id}, which is what lets an
 * application refuse a file issued for another product of the same account.
 *
 * <p>Plain nullable accessors, not {@code Optional}-wrapped -- reserved for fields where the wire
 * genuinely distinguishes absent from null, which a straightforward Jackson binding onto this
 * minimal offline-decode model does not do.
 */
public final class License {

  private final String id;
  private final String key;
  private final boolean suspended;
  private final Instant expiry;
  private final Instant lastValidatedAt;
  private final Instant lastCheckInAt;
  private final Map<String, Object> metadata;
  private final String name;
  private final String status;
  private final String scheme;
  private final Integer maxMachines;
  private final Integer maxUsers;
  private final int machinesCount;
  private final Instant lastCheckOutAt;
  private final Instant created;
  private final Instant updated;
  private final boolean protectedLicense;
  private final boolean floating;
  private final boolean strict;
  private final boolean encrypted;
  private final String policyId;
  private final String productId;
  private final String ownerId;
  private final String groupId;
  private final String environmentId;
  private final Integer maxCores;
  private final Long maxMemory;
  private final Long maxDisk;
  private final Integer maxProcesses;
  private final List<String> entitlements;

  License(String id, String key, boolean suspended, Instant expiry, Instant lastValidatedAt,
      Instant lastCheckInAt, Map<String, Object> metadata) {
    this(id, key, suspended, expiry, lastValidatedAt, lastCheckInAt, metadata, null, null, null,
        null, null, 0, null, null, null, false, false, false, false);
  }

  @SuppressWarnings("checkstyle:ParameterNumber")
  License(String id, String key, boolean suspended, Instant expiry, Instant lastValidatedAt,
      Instant lastCheckInAt, Map<String, Object> metadata, String name, String status,
      String scheme, Integer maxMachines, Integer maxUsers, int machinesCount,
      Instant lastCheckOutAt, Instant created, Instant updated, boolean protectedLicense,
      boolean floating, boolean strict, boolean encrypted) {
    this(id, key, suspended, expiry, lastValidatedAt, lastCheckInAt, metadata, name, status, scheme,
        maxMachines, maxUsers, machinesCount, lastCheckOutAt, created, updated, protectedLicense,
        floating, strict, encrypted, null, null, null, null, null, null, null, null, null, null);
  }

  @SuppressWarnings("checkstyle:ParameterNumber")
  License(String id, String key, boolean suspended, Instant expiry, Instant lastValidatedAt,
      Instant lastCheckInAt, Map<String, Object> metadata, String name, String status,
      String scheme, Integer maxMachines, Integer maxUsers, int machinesCount,
      Instant lastCheckOutAt, Instant created, Instant updated, boolean protectedLicense,
      boolean floating, boolean strict, boolean encrypted, String policyId, String productId,
      String ownerId, String groupId, String environmentId, Integer maxCores, Long maxMemory,
      Long maxDisk, Integer maxProcesses, List<String> entitlements) {
    this.id = id;
    this.key = key;
    this.suspended = suspended;
    this.expiry = expiry;
    this.lastValidatedAt = lastValidatedAt;
    this.lastCheckInAt = lastCheckInAt;
    this.metadata = metadata;
    this.name = name;
    this.status = status;
    this.scheme = scheme;
    this.maxMachines = maxMachines;
    this.maxUsers = maxUsers;
    this.machinesCount = machinesCount;
    this.lastCheckOutAt = lastCheckOutAt;
    this.created = created;
    this.updated = updated;
    this.protectedLicense = protectedLicense;
    this.floating = floating;
    this.strict = strict;
    this.encrypted = encrypted;
    this.policyId = policyId;
    this.productId = productId;
    this.ownerId = ownerId;
    this.groupId = groupId;
    this.environmentId = environmentId;
    this.maxCores = maxCores;
    this.maxMemory = maxMemory;
    this.maxDisk = maxDisk;
    this.maxProcesses = maxProcesses;
    this.entitlements = entitlements == null ? null
        : Collections.unmodifiableList(new ArrayList<>(entitlements));
  }

  /**
   * Decodes a single {@code {id, type, attributes}} license resource node, as returned by the
   * validation and check-in endpoints. Returns {@code null} for a null or absent node.
   */
  public static License fromResourceNode(JsonNode resource) {
    if (resource == null || resource.isNull()) {
      return null;
    }
    JsonNode attrs = resource.path("attributes");
    return new License(
        WireNodes.text(resource, "id"),
        WireNodes.text(attrs, "key"),
        WireNodes.bool(attrs, "suspended"),
        WireNodes.instant(attrs, "expiry"),
        WireNodes.instant(attrs, "last_validated_at"),
        WireNodes.instant(attrs, "last_check_in_at"),
        WireNodes.objectMap(attrs, "metadata"),
        WireNodes.text(attrs, "name"),
        WireNodes.text(attrs, "status"),
        WireNodes.text(attrs, "scheme"),
        WireNodes.integer(attrs, "max_machines"),
        WireNodes.integer(attrs, "max_users"),
        WireNodes.intOrZero(attrs, "machines_count"),
        WireNodes.instant(attrs, "last_check_out_at"),
        WireNodes.instant(attrs, "created"),
        WireNodes.instant(attrs, "updated"),
        WireNodes.bool(attrs, "protected"),
        WireNodes.bool(attrs, "floating"),
        WireNodes.bool(attrs, "strict"),
        WireNodes.bool(attrs, "encrypted"),
        WireNodes.text(attrs, "policy_id"),
        WireNodes.text(attrs, "product_id"),
        WireNodes.text(attrs, "owner_id"),
        WireNodes.text(attrs, "group_id"),
        WireNodes.text(attrs, "environment_id"),
        WireNodes.integer(attrs, "max_cores"),
        WireNodes.longValue(attrs, "max_memory"),
        WireNodes.longValue(attrs, "max_disk"),
        WireNodes.integer(attrs, "max_processes"),
        WireNodes.textList(attrs, "entitlements"));
  }

  /** Returns the id of the policy this license was issued under, or {@code null}. */
  public String policyId() {
    return policyId;
  }

  /**
   * Returns the id of the product this license belongs to, or {@code null} on a response that does
   * not carry it. A verified {@code .lic} file always does: compare it with the product your
   * application ships as, because one account's files all verify under the same signing keys.
   */
  public String productId() {
    return productId;
  }

  /** Returns the owning user's id, or {@code null}. */
  public String ownerId() {
    return ownerId;
  }

  /** Returns the owning group's id, or {@code null}. */
  public String groupId() {
    return groupId;
  }

  /** Returns the environment id, or {@code null}. */
  public String environmentId() {
    return environmentId;
  }

  /** Returns the core limit carried on the license, or {@code null}. */
  public Integer maxCores() {
    return maxCores;
  }

  /** Returns the memory limit in megabytes carried on the license, or {@code null}. */
  public Long maxMemory() {
    return maxMemory;
  }

  /** Returns the disk limit in megabytes carried on the license, or {@code null}. */
  public Long maxDisk() {
    return maxDisk;
  }

  /** Returns the process limit carried on the license, or {@code null}. */
  public Integer maxProcesses() {
    return maxProcesses;
  }

  /**
   * Returns the entitlement codes signed into a checkout payload, sorted ascending, or
   * {@code null} when the payload does not carry them -- a file issued by a server that predates
   * the field, or any response that is not a checkout. {@code null} is not "no entitlements":
   * gating on it must fail closed.
   */
  public List<String> entitlements() {
    return entitlements;
  }

  /** Returns the license's display name, or {@code null}. */
  public String name() {
    return name;
  }

  /** Returns the license status string, or {@code null} when decoded from an offline file. */
  public String status() {
    return status;
  }

  /** Returns the key/checkout signing scheme as a raw wire string, or {@code null}. */
  public String scheme() {
    return scheme;
  }

  /** Returns the machine limit carried on the license, or {@code null}. */
  public Integer maxMachines() {
    return maxMachines;
  }

  /** Returns the user limit carried on the license, or {@code null}. */
  public Integer maxUsers() {
    return maxUsers;
  }

  /** Returns how many machines are currently registered against this license. */
  public int machinesCount() {
    return machinesCount;
  }

  /** Returns when the license was last checked out, or {@code null}. */
  public Instant lastCheckOutAt() {
    return lastCheckOutAt;
  }

  /** Returns when the license was created, or {@code null}. */
  public Instant created() {
    return created;
  }

  /** Returns when the license was last updated, or {@code null}. */
  public Instant updated() {
    return updated;
  }

  /** Returns whether the license is protected. */
  public boolean isProtected() {
    return protectedLicense;
  }

  /** Returns whether the license is floating. */
  public boolean floating() {
    return floating;
  }

  /** Returns whether the license is strict. */
  public boolean strict() {
    return strict;
  }

  /** Returns whether checkout files for this license are encrypted. */
  public boolean encrypted() {
    return encrypted;
  }

  /** Returns the license's unique identifier. */
  public String id() {
    return id;
  }

  /** Returns the license key string, or {@code null} if none. */
  public String key() {
    return key;
  }

  /** Returns whether the license has been manually suspended. */
  public boolean suspended() {
    return suspended;
  }

  /** Returns the license's expiration timestamp, or {@code null} if none. */
  public Instant expiry() {
    return expiry;
  }

  /** Returns the timestamp of the license's last successful validation, or {@code null}. */
  public Instant lastValidatedAt() {
    return lastValidatedAt;
  }

  /** Returns the timestamp of the license's last check-in, or {@code null}. */
  public Instant lastCheckInAt() {
    return lastCheckInAt;
  }

  /**
   * Returns an unmodifiable view of arbitrary key/value metadata attached to the license, or
   * {@code null}.
   */
  public Map<String, Object> metadata() {
    return metadata == null ? null : Collections.unmodifiableMap(metadata);
  }

  /**
   * Parses a {@code {"data": {...}}} JSON:API license-resource payload -- shared by {@code
   * TamgaClient}'s response mapping and {@code LicenseFile}'s embedded-payload parsing, so both
   * paths produce an identically-shaped result.
   *
   * @throws IOException if the payload is not valid JSON matching the expected resource shape.
   */
  public static License parseResourcePayload(byte[] json) throws IOException {
    return fromResourceNode(VerifiedPayloadNodes.data(json, "License"));
  }

  /**
   * As {@link #parseResourcePayload(byte[])}, also returning the claims that were signed alongside
   * the resource, and the whole parsed payload.
   *
   * <p>This is the verified-file path, so it is strict where the online decoder is lenient: the
   * always-signed {@code policy_id} and {@code product_id} must be present, and an {@code expiry}
   * or {@code suspended} value that is present but unreadable is an error, never "no expiry".
   * Leniency there would turn a malformed signed field into a license that never lapses.
   *
   * @throws IOException if the payload is malformed, lacks its signed {@code meta} claims (a
   *     pre-v2 file), or lacks a field the server always signs.
   */
  public static LicenseWithClaims parseResourcePayloadWithClaims(byte[] json) throws IOException {
    JsonNode root = VerifiedPayloadNodes.root(json, "License");
    JsonNode data = VerifiedPayloadNodes.requireData(root, "License");
    final LicenseFileClaims claims = VerifiedPayloadNodes.claims(root, "License");
    JsonNode attrs = data.path("attributes");
    VerifiedPayloadNodes.requireText(attrs, "policy_id", "License");
    VerifiedPayloadNodes.requireText(attrs, "product_id", "License");
    VerifiedPayloadNodes.requireInstantIfPresent(attrs, "expiry", "License");
    VerifiedPayloadNodes.requireBooleanIfPresent(attrs, "suspended", "License");
    return new LicenseWithClaims(fromResourceNode(data), claims, root);
  }

  /** A license together with the signed claims of the file it came from. */
  public static final class LicenseWithClaims {
    private final License license;
    private final LicenseFileClaims claims;
    private final JsonNode raw;

    LicenseWithClaims(License license, LicenseFileClaims claims, JsonNode raw) {
      this.license = license;
      this.claims = claims;
      this.raw = raw;
    }

    /** Returns the license carried by the file. */
    public License license() {
      return license;
    }

    /** Returns the signed {@code iat}/{@code exp}/{@code jti}/{@code kid} claims. */
    public LicenseFileClaims claims() {
      return claims;
    }

    /**
     * Returns a copy of the whole verified payload ({@code data} and {@code meta}), so a field the
     * server signs in future is reachable before this SDK models it.
     */
    public JsonNode raw() {
      return raw.deepCopy();
    }
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof License)) {
      return false;
    }
    License license = (License) other;
    return suspended == license.suspended
        && Objects.equals(id, license.id)
        && Objects.equals(key, license.key)
        && Objects.equals(expiry, license.expiry)
        && Objects.equals(lastValidatedAt, license.lastValidatedAt)
        && Objects.equals(lastCheckInAt, license.lastCheckInAt)
        && Objects.equals(metadata, license.metadata)
        && Objects.equals(policyId, license.policyId)
        && Objects.equals(productId, license.productId)
        && Objects.equals(entitlements, license.entitlements);
  }

  @Override
  public int hashCode() {
    return Objects.hash(id, key, suspended, expiry, lastValidatedAt, lastCheckInAt, metadata,
        policyId, productId, entitlements);
  }

  /** Never prints the license key: a log line must not be a way to leak a credential. */
  @Override
  public String toString() {
    return "License{id=" + id + ", key=" + (key == null ? "null" : "***") + ", status=" + status
        + ", suspended=" + suspended + ", expiry=" + expiry + ", productId=" + productId
        + ", policyId=" + policyId + "}";
  }
}
