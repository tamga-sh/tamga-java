package sh.tamga.sdk.model;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.time.Instant;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;

/**
 * A machine resource, flattened from the JSON:API {@code data.id} + {@code data.attributes}
 * shape, mirroring {@link License}'s flattening pattern.
 *
 * <p>The same type serves two paths: the subset embedded in a checked-out {@code .machine} file
 * ({@code sh.tamga.sdk.checkout.MachineFile}) and the full resource returned by the machine
 * endpoints. A field the current path does not carry is simply {@code null}.
 */
public final class Machine {

  private final String id;
  private final String fingerprint;
  private final String name;
  private final String platform;
  private final HeartbeatStatus heartbeatStatus;
  private final Instant lastHeartbeatAt;
  private final Instant lastCheckOutAt;
  private final Map<String, Object> metadata;
  private final String ip;
  private final String hostname;
  private final Integer cores;
  private final Long memory;
  private final Long disk;
  private final Instant nextHeartbeatAt;
  private final Instant created;
  private final Instant updated;
  private final String licenseId;
  private final String policyId;
  private final String ownerId;
  private final String groupId;
  private final String environmentId;
  private final String fingerprintScheme;
  private final String fingerprintSource;
  private final FingerprintStrength fingerprintStrength;
  private final boolean fingerprintBelowMinimum;

  Machine(String id, String fingerprint, String name, String platform,
      HeartbeatStatus heartbeatStatus, Instant lastHeartbeatAt, Instant lastCheckOutAt,
      Map<String, Object> metadata) {
    this(id, fingerprint, name, platform, heartbeatStatus, lastHeartbeatAt, lastCheckOutAt,
        metadata, null, null, null, null, null, null, null, null);
  }

  @SuppressWarnings("checkstyle:ParameterNumber")
  Machine(String id, String fingerprint, String name, String platform,
      HeartbeatStatus heartbeatStatus, Instant lastHeartbeatAt, Instant lastCheckOutAt,
      Map<String, Object> metadata, String ip, String hostname, Integer cores, Long memory,
      Long disk, Instant nextHeartbeatAt, Instant created, Instant updated) {
    this(id, fingerprint, name, platform, heartbeatStatus, lastHeartbeatAt, lastCheckOutAt,
        metadata, ip, hostname, cores, memory, disk, nextHeartbeatAt, created, updated, null, null,
        null, null, null);
  }

  @SuppressWarnings("checkstyle:ParameterNumber")
  Machine(String id, String fingerprint, String name, String platform,
      HeartbeatStatus heartbeatStatus, Instant lastHeartbeatAt, Instant lastCheckOutAt,
      Map<String, Object> metadata, String ip, String hostname, Integer cores, Long memory,
      Long disk, Instant nextHeartbeatAt, Instant created, Instant updated, String licenseId,
      String policyId, String ownerId, String groupId, String environmentId) {
    this(id, fingerprint, name, platform, heartbeatStatus, lastHeartbeatAt, lastCheckOutAt,
        metadata, ip, hostname, cores, memory, disk, nextHeartbeatAt, created, updated, licenseId,
        policyId, ownerId, groupId, environmentId, null, null, null, false);
  }

  @SuppressWarnings("checkstyle:ParameterNumber")
  Machine(String id, String fingerprint, String name, String platform,
      HeartbeatStatus heartbeatStatus, Instant lastHeartbeatAt, Instant lastCheckOutAt,
      Map<String, Object> metadata, String ip, String hostname, Integer cores, Long memory,
      Long disk, Instant nextHeartbeatAt, Instant created, Instant updated, String licenseId,
      String policyId, String ownerId, String groupId, String environmentId,
      String fingerprintScheme, String fingerprintSource, FingerprintStrength fingerprintStrength,
      boolean fingerprintBelowMinimum) {
    this.id = id;
    this.fingerprint = fingerprint;
    this.name = name;
    this.platform = platform;
    this.heartbeatStatus = heartbeatStatus;
    this.lastHeartbeatAt = lastHeartbeatAt;
    this.lastCheckOutAt = lastCheckOutAt;
    this.metadata = metadata;
    this.ip = ip;
    this.hostname = hostname;
    this.cores = cores;
    this.memory = memory;
    this.disk = disk;
    this.nextHeartbeatAt = nextHeartbeatAt;
    this.created = created;
    this.updated = updated;
    this.licenseId = licenseId;
    this.policyId = policyId;
    this.ownerId = ownerId;
    this.groupId = groupId;
    this.environmentId = environmentId;
    this.fingerprintScheme = fingerprintScheme;
    this.fingerprintSource = fingerprintSource;
    this.fingerprintStrength =
        fingerprintStrength == null ? FingerprintStrength.UNREPORTED : fingerprintStrength;
    this.fingerprintBelowMinimum = fingerprintBelowMinimum;
  }

  /**
   * Decodes a single {@code {id, type, attributes}} machine resource node, as returned by the
   * machine endpoints. Returns {@code null} for a null or absent node.
   */
  public static Machine fromResourceNode(JsonNode resource) {
    if (resource == null || resource.isNull()) {
      return null;
    }
    JsonNode attrs = resource.path("attributes");
    return new Machine(
        WireNodes.text(resource, "id"),
        WireNodes.text(attrs, "fingerprint"),
        WireNodes.text(attrs, "name"),
        WireNodes.text(attrs, "platform"),
        HeartbeatStatus.fromWireValue(WireNodes.text(attrs, "heartbeat_status")),
        WireNodes.instant(attrs, "last_heartbeat_at"),
        WireNodes.instant(attrs, "last_check_out_at"),
        WireNodes.objectMap(attrs, "metadata"),
        WireNodes.text(attrs, "ip"),
        WireNodes.text(attrs, "hostname"),
        WireNodes.integer(attrs, "cores"),
        WireNodes.longValue(attrs, "memory"),
        WireNodes.longValue(attrs, "disk"),
        WireNodes.instant(attrs, "next_heartbeat_at"),
        WireNodes.instant(attrs, "created"),
        WireNodes.instant(attrs, "updated"),
        WireNodes.text(attrs, "license_id"),
        WireNodes.text(attrs, "policy_id"),
        WireNodes.text(attrs, "owner_id"),
        WireNodes.text(attrs, "group_id"),
        WireNodes.text(attrs, "environment_id"),
        WireNodes.text(attrs, "fingerprint_scheme"),
        WireNodes.text(attrs, "fingerprint_source"),
        WireNodes.fingerprintStrength(attrs, "fingerprint_strength"),
        WireNodes.bool(attrs, "fingerprint_below_minimum"));
  }

  /**
   * Returns how the fingerprint was derived: {@code "tamga-hw-v1"} for a hardware fingerprint from
   * {@code HardwareFingerprints}, {@code "custom"} for one the vendor chose, or {@code null} when
   * the activation reported nothing.
   *
   * <p>A self-description the client made, not something the server verified. {@code null} too on
   * a response from a server that predates it, and in a {@code .machine} file issued before it.
   */
  public String fingerprintScheme() {
    return fingerprintScheme;
  }

  /**
   * Returns which hardware source produced the fingerprint ({@code "boot-disk-serial"},
   * {@code "smbios-system-uuid"}, {@code "permanent-mac"}, ...), when the scheme is
   * {@code tamga-hw-v1} and the label is one the server knows; {@code null} otherwise. Compare with
   * {@link sh.tamga.sdk.fingerprint.Source#label()}.
   */
  public String fingerprintSource() {
    return fingerprintSource;
  }

  /**
   * Returns how far the fingerprint can be trusted to identify the hardware, as the server rates
   * it. The server derives this from {@link #fingerprintSource()} and never from what the client
   * claims in {@code metadata.fingerprint}, so a patched client cannot talk its way up.
   *
   * <p>Never {@code null}: {@link FingerprintStrength#UNREPORTED} on a machine created before the
   * server tracked provenance, on a response from an older server, and in a {@code .machine} file
   * issued before it.
   */
  public FingerprintStrength fingerprintStrength() {
    return fingerprintStrength;
  }

  /**
   * Returns {@code true} when {@link #fingerprintStrength()} ranks below the machine's policy's
   * {@link Policy#fingerprintMinStrength()} <em>as it is now</em>, so editing the policy re-flags
   * machines created under the old minimum. Always {@code false} when the policy sets none, and
   * when the response does not carry it.
   *
   * <p>A flag only: the server never refuses an activation over it. In a signed {@code .machine}
   * file it is the verdict at the moment of checkout, not a live one.
   */
  public boolean fingerprintBelowMinimum() {
    return fingerprintBelowMinimum;
  }

  /** Returns the id of the license this machine is registered against, or {@code null}. */
  public String licenseId() {
    return licenseId;
  }

  /** Returns the id of the policy the machine's license was issued under, or {@code null}. */
  public String policyId() {
    return policyId;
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

  /** Returns the machine's reported IP address, or {@code null}. */
  public String ip() {
    return ip;
  }

  /** Returns the machine's hostname, or {@code null}. */
  public String hostname() {
    return hostname;
  }

  /** Returns the machine's reported core count, or {@code null}. */
  public Integer cores() {
    return cores;
  }

  /**
   * Returns the machine's reported memory in <b>megabytes</b>, or {@code null}.
   *
   * <p>Not bytes. The column is documented as megabytes server-side and feeds the license's
   * {@code machines_memory_count}, which the policy's memory limit is checked against at
   * activation.
   */
  public Long memory() {
    return memory;
  }

  /** Returns the machine's reported disk in <b>megabytes</b>, or {@code null}. Not bytes. */
  public Long disk() {
    return disk;
  }

  /**
   * Returns when the next heartbeat is expected, or {@code null}.
   *
   * <p><b>Whether this reflects the real policy window depends on which call produced the
   * machine.</b> The server derives the field from the heartbeat window joined onto the machine
   * row, and only some routes perform that join:
   *
   * <table border="1">
   *   <caption>What each route's {@code next_heartbeat_at} is measured against</caption>
   *   <tr><th>Route</th><th>Window used</th></tr>
   *   <tr><td>{@code GET /machines/{id}}, {@code GET /machines}</td>
   *       <td>the policy's {@code heartbeat_duration}</td></tr>
   *   <tr><td>{@code POST /machines/{id}/actions/check-out}</td>
   *       <td>the policy's {@code heartbeat_duration}</td></tr>
   *   <tr><td>{@code POST /machines/{id}/actions/generate-offline-proof}</td>
   *       <td>the policy's {@code heartbeat_duration}</td></tr>
   *   <tr><td>{@code POST /machines} (create/activate)</td><td>the 600-second fallback</td></tr>
   *   <tr><td>{@code POST /machines/{id}/actions/ping-heartbeat}</td>
   *       <td>the 600-second fallback</td></tr>
   *   <tr><td>{@code POST /machines/{id}/actions/reset-heartbeat}</td>
   *       <td>the 600-second fallback</td></tr>
   *   <tr><td>{@code PATCH /machines/{id}}</td><td>the 600-second fallback</td></tr>
   * </table>
   *
   * <p>Subtracting {@link #lastHeartbeatAt()} from this field recovers the effective window on the
   * first group only, and nothing on the wire says which group a given response came from. Do not
   * size a ping interval from it -- read the policy instead, through
   * {@code TamgaClient.getLicensePolicy}.
   */
  public Instant nextHeartbeatAt() {
    return nextHeartbeatAt;
  }

  /** Returns when the machine was registered, or {@code null}. */
  public Instant created() {
    return created;
  }

  /** Returns when the machine was last updated, or {@code null}. */
  public Instant updated() {
    return updated;
  }

  /** Returns the machine's unique ID. */
  public String id() {
    return id;
  }

  /** Returns the machine's fingerprint identifier, or {@code null}. */
  public String fingerprint() {
    return fingerprint;
  }

  /** Returns the machine's display name, or {@code null}. */
  public String name() {
    return name;
  }

  /** Returns the machine's platform/OS identifier, or {@code null}. */
  public String platform() {
    return platform;
  }

  /** Returns the machine's current heartbeat status. */
  public HeartbeatStatus heartbeatStatus() {
    return heartbeatStatus;
  }

  /** Returns when the machine last sent a heartbeat ping, or {@code null}. */
  public Instant lastHeartbeatAt() {
    return lastHeartbeatAt;
  }

  /**
   * Returns when the machine was last checked out (offline {@code .machine} file issued), or
   * {@code null}.
   */
  public Instant lastCheckOutAt() {
    return lastCheckOutAt;
  }

  /**
   * Returns an unmodifiable view of arbitrary caller-supplied metadata attached to the machine,
   * or {@code null}.
   */
  public Map<String, Object> metadata() {
    return metadata == null ? null : Collections.unmodifiableMap(metadata);
  }

  /**
   * Parses a {@code {"data": {...}}} JSON:API machine-resource payload.
   *
   * @throws IOException if the payload is not valid JSON matching the expected resource shape.
   */
  public static Machine parseResourcePayload(byte[] json) throws IOException {
    return fromResourceNode(VerifiedPayloadNodes.data(json, "Machine"));
  }

  /**
   * As {@link #parseResourcePayload(byte[])}, also returning the signed claims and the whole
   * parsed payload.
   *
   * <p>{@code license_id} and {@code policy_id} are read when present. This parser does not
   * require them; {@code MachineFile}, the verify entry point, does, and rejects a file without
   * them.
   *
   * @throws IOException if the payload is malformed or lacks its signed {@code meta} claims.
   */
  public static MachineWithClaims parseResourcePayloadWithClaims(byte[] json) throws IOException {
    JsonNode root = VerifiedPayloadNodes.root(json, "Machine");
    JsonNode data = VerifiedPayloadNodes.requireData(root, "Machine");
    LicenseFileClaims claims = VerifiedPayloadNodes.claims(root, "Machine");
    return new MachineWithClaims(fromResourceNode(data), claims, root);
  }

  /** A machine together with the signed claims of the file it came from. */
  public static final class MachineWithClaims {
    private final Machine machine;
    private final LicenseFileClaims claims;
    private final JsonNode raw;

    MachineWithClaims(Machine machine, LicenseFileClaims claims, JsonNode raw) {
      this.machine = machine;
      this.claims = claims;
      this.raw = raw;
    }

    /** Returns the machine carried by the file. */
    public Machine machine() {
      return machine;
    }

    /** Returns the signed {@code iat}/{@code exp}/{@code jti}/{@code kid} claims. */
    public LicenseFileClaims claims() {
      return claims;
    }

    /** Returns a copy of the whole verified payload ({@code data} and {@code meta}). */
    public JsonNode raw() {
      return raw.deepCopy();
    }
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof Machine)) {
      return false;
    }
    Machine machine = (Machine) other;
    return Objects.equals(id, machine.id)
        && Objects.equals(fingerprint, machine.fingerprint)
        && Objects.equals(name, machine.name)
        && Objects.equals(platform, machine.platform)
        && heartbeatStatus == machine.heartbeatStatus
        && Objects.equals(lastHeartbeatAt, machine.lastHeartbeatAt)
        && Objects.equals(lastCheckOutAt, machine.lastCheckOutAt)
        && Objects.equals(metadata, machine.metadata)
        && Objects.equals(licenseId, machine.licenseId)
        && Objects.equals(policyId, machine.policyId)
        && Objects.equals(fingerprintScheme, machine.fingerprintScheme)
        && Objects.equals(fingerprintSource, machine.fingerprintSource)
        && fingerprintStrength.equals(machine.fingerprintStrength)
        && fingerprintBelowMinimum == machine.fingerprintBelowMinimum;
  }

  @Override
  public int hashCode() {
    return Objects.hash(id, fingerprint, name, platform, heartbeatStatus, lastHeartbeatAt,
        lastCheckOutAt, metadata, licenseId, policyId, fingerprintScheme, fingerprintSource,
        fingerprintStrength, fingerprintBelowMinimum);
  }
}
