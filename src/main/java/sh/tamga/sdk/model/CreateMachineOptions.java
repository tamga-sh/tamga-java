package sh.tamga.sdk.model;

import java.util.LinkedHashMap;
import java.util.Map;
import sh.tamga.sdk.InstallationIdentity;
import sh.tamga.sdk.fingerprint.FingerprintMetadata;
import sh.tamga.sdk.fingerprint.HardwareFingerprint;

/**
 * Options for registering a machine against a license. {@code fingerprint} and {@code licenseId}
 * are required; everything else is optional and omitted when unset.
 *
 * <p>Machine, core, memory and disk limits <b>are</b> checked at creation time, through the
 * policy's overage strategy: a strict policy rejects the create with
 * {@code 422 MACHINE_LIMIT_EXCEEDED} / {@code CORE_LIMIT_EXCEEDED} /
 * {@code MEMORY_LIMIT_EXCEEDED} / {@code DISK_LIMIT_EXCEEDED}, while a permissive one
 * ({@code ALLOW_ACCESS}, {@code ALLOW_1_25X_OVERAGE}) lets the row through and surfaces the limit
 * only at validation. Both outcomes are possible, which is why
 * {@code TamgaClient.activateMachine} handles the rejection <em>and</em> keeps the
 * create-validate-rollback path.
 *
 * <p><b>{@code memory} and {@code disk} are megabytes, not bytes.</b> Reporting 16 GiB as
 * {@code 17179869184} inflates the license's running total by a factor of 1,048,576 and makes the
 * next activation on that license fail with {@code MEMORY_LIMIT_EXCEEDED}.
 */
public final class CreateMachineOptions {

  private final String fingerprint;
  private final String licenseId;
  private final String name;
  private final String ip;
  private final String hostname;
  private final String platform;
  private final Integer cores;
  private final Long memory;
  private final Long disk;
  private final Map<String, Object> metadata;
  private final HardwareFingerprint detected;
  private final boolean customDescribed;
  private final boolean installation;

  @SuppressWarnings("checkstyle:ParameterNumber")
  private CreateMachineOptions(String fingerprint, String licenseId, String name, String ip,
      String hostname, String platform, Integer cores, Long memory, Long disk,
      Map<String, Object> metadata, HardwareFingerprint detected, boolean customDescribed,
      boolean installation) {
    this.installation = installation;
    this.fingerprint = fingerprint;
    this.licenseId = licenseId;
    this.name = name;
    this.ip = ip;
    this.hostname = hostname;
    this.platform = platform;
    this.cores = cores;
    this.memory = memory;
    this.disk = disk;
    this.metadata = metadata;
    this.detected = detected;
    this.customDescribed = customDescribed;
  }

  /** Creates options for the given machine fingerprint and owning license. Both are required. */
  public static CreateMachineOptions of(String fingerprint, String licenseId) {
    return new CreateMachineOptions(fingerprint, licenseId, null, null, null, null, null, null,
        null, null, null, false, false);
  }

  /**
   * Creates options for a machine whose fingerprint was detected from its hardware.
   *
   * <p>The request also carries {@code metadata.fingerprint} -- the scheme, source and strength --
   * so the server can tell how hard the fingerprint is to carry to another machine. The key is
   * reserved: if {@link #withMetadata} supplies one, rendering the request body refuses with an
   * {@link IllegalArgumentException} rather than overwriting or dropping it.
   *
   * @param fingerprint a fingerprint from {@code Detector.detect()}
   * @param licenseId the owning license
   * @return options for that machine
   */
  public static CreateMachineOptions of(HardwareFingerprint fingerprint, String licenseId) {
    if (fingerprint == null) {
      throw new NullPointerException("fingerprint");
    }
    return new CreateMachineOptions(fingerprint.value(), licenseId, null, null, null, null, null,
        null, null, null, fingerprint, false, false);
  }

  /**
   * Options for a machine identified by an installation identity, for places without a stable
   * hardware identifier. The fingerprint is the identity's and {@code metadata.fingerprint} records
   * its provenance.
   *
   * @param identity the identity, from {@code InstallationIdentity.loadOrCreate}
   * @param licenseId the license to activate on
   */
  public static CreateMachineOptions ofInstallation(InstallationIdentity identity,
      String licenseId) {
    if (identity == null) {
      throw new NullPointerException("identity");
    }
    return new CreateMachineOptions(identity.fingerprint(), licenseId, null, null, null, null,
        null, null, null, null, null, false, true);
  }

  /** Returns a copy with a display name. */
  public CreateMachineOptions withName(String value) {
    return new CreateMachineOptions(fingerprint, licenseId, value, ip, hostname, platform, cores,
        memory, disk, metadata, detected, customDescribed,
        installation);
  }

  /** Returns a copy with an IP address. */
  public CreateMachineOptions withIp(String value) {
    return new CreateMachineOptions(fingerprint, licenseId, name, value, hostname, platform, cores,
        memory, disk, metadata, detected, customDescribed,
        installation);
  }

  /** Returns a copy with a hostname. */
  public CreateMachineOptions withHostname(String value) {
    return new CreateMachineOptions(fingerprint, licenseId, name, ip, value, platform, cores,
        memory, disk, metadata, detected, customDescribed,
        installation);
  }

  /** Returns a copy with a platform identifier. */
  public CreateMachineOptions withPlatform(String value) {
    return new CreateMachineOptions(fingerprint, licenseId, name, ip, hostname, value, cores,
        memory, disk, metadata, detected, customDescribed,
        installation);
  }

  /** Returns a copy reporting a core count, which validation checks against the policy limit. */
  public CreateMachineOptions withCores(Integer value) {
    return new CreateMachineOptions(fingerprint, licenseId, name, ip, hostname, platform, value,
        memory, disk, metadata, detected, customDescribed,
        installation);
  }

  /** Returns a copy reporting memory in <b>megabytes</b>. Not bytes -- see this class's note. */
  public CreateMachineOptions withMemory(Long value) {
    return new CreateMachineOptions(fingerprint, licenseId, name, ip, hostname, platform, cores,
        value, disk, metadata, detected, customDescribed,
        installation);
  }

  /** Returns a copy reporting disk in <b>megabytes</b>. Not bytes -- see this class's note. */
  public CreateMachineOptions withDisk(Long value) {
    return new CreateMachineOptions(fingerprint, licenseId, name, ip, hostname, platform, cores,
        memory, value, metadata, detected, customDescribed,
        installation);
  }

  /** Returns a copy carrying arbitrary metadata. */
  public CreateMachineOptions withMetadata(Map<String, Object> value) {
    return new CreateMachineOptions(fingerprint, licenseId, name, ip, hostname, platform, cores,
        memory, disk, value == null ? null : new LinkedHashMap<>(value), detected,
        customDescribed, installation);
  }

  /**
   * Returns options that describe their fingerprint for an activation.
   *
   * <p>Options made from a detected fingerprint already do and are returned as they are. Any other
   * fingerprint is one the vendor chose, so a copy is returned that renders
   * {@code {"fingerprint": {"scheme": "custom"}}} into its metadata -- the custom string itself is
   * never in it. The description is a property of these options, applied when the request body is
   * rendered, not text written into the metadata: calling this twice, or setting new metadata
   * afterwards, can neither duplicate it nor leave a stale one behind, and the caller's own map is
   * never modified. Called by {@code TamgaClient.activateMachine}; there is no reason to call it
   * directly.
   *
   * @return these options, or a copy that describes a custom fingerprint
   * @throws IllegalArgumentException if the caller's metadata already holds the reserved
   *     {@code fingerprint} key
   */
  public CreateMachineOptions describedForActivation() {
    // Refuse now rather than when the body is rendered, so no request is made first.
    FingerprintMetadata.merge(detected, metadata);
    if (installation || detected != null || customDescribed) {
      return this;
    }
    return new CreateMachineOptions(fingerprint, licenseId, name, ip, hostname, platform, cores,
        memory, disk, metadata, null, true, false);
  }

  /** Returns the machine fingerprint. */
  public String fingerprint() {
    return fingerprint;
  }

  /** Returns the id of the license this machine is registered against. */
  public String licenseId() {
    return licenseId;
  }

  /**
   * Renders the JSON:API request body.
   *
   * <p>Machine creation is the <b>only</b> create in this API that is enveloped -- components and
   * processes post flat bodies. Do not "normalize" this: the asymmetry is real server behaviour.
   *
   * <p>{@code metadata} defaults to an empty object rather than null, matching the rest of the SDK
   * fleet.
   */
  public Map<String, Object> toRequestBody() {
    Map<String, Object> attributes = new LinkedHashMap<>();
    attributes.put("fingerprint", fingerprint);
    attributes.put("name", name);
    attributes.put("ip", ip);
    attributes.put("hostname", hostname);
    attributes.put("platform", platform);
    attributes.put("cores", cores);
    attributes.put("memory", memory);
    attributes.put("disk", disk);
    attributes.put("metadata", requestMetadata());

    Map<String, Object> licenseIdentifier = new LinkedHashMap<>();
    licenseIdentifier.put("type", "licenses");
    licenseIdentifier.put("id", licenseId);
    Map<String, Object> licenseRelationship = new LinkedHashMap<>();
    licenseRelationship.put("data", licenseIdentifier);
    Map<String, Object> relationships = new LinkedHashMap<>();
    relationships.put("license", licenseRelationship);

    Map<String, Object> data = new LinkedHashMap<>();
    data.put("type", "machines");
    data.put("attributes", attributes);
    data.put("relationships", relationships);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("data", data);
    return body;
  }

  private Map<String, Object> requestMetadata() {
    if (installation) {
      return FingerprintMetadata.mergeInstallation(metadata);
    }
    if (detected != null || customDescribed) {
      return FingerprintMetadata.merge(detected, metadata);
    }
    return metadata == null ? new LinkedHashMap<String, Object>() : metadata;
  }
}
