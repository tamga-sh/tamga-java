package sh.tamga.sdk.fingerprint;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Builds the {@code metadata} an activation sends so the server can see how its fingerprint was
 * made.
 *
 * <p>The key {@code fingerprint} is reserved. A caller whose own metadata already holds it gets an
 * {@link IllegalArgumentException} rather than an overwrite or a silent drop, because either of
 * those would leave the server believing something the caller did not say. Every other key passes
 * through unchanged.
 */
public final class FingerprintMetadata {

  /** The reserved top-level metadata key. */
  public static final String KEY = "fingerprint";

  /** The scheme value for a fingerprint the vendor chose rather than the SDK detected. */
  public static final String CUSTOM_SCHEME = "custom";

  private FingerprintMetadata() {
  }

  /**
   * Merges the fingerprint description into the caller's metadata.
   *
   * @param detected the detected fingerprint, or {@code null} for a vendor-chosen ("custom") one
   * @param callerMetadata the caller's own metadata; {@code null} reads as empty. Not modified.
   * @return a new map: the caller's entries, in order, then {@code fingerprint}
   * @throws IllegalArgumentException if the caller's metadata already holds the reserved key
   */
  public static Map<String, Object> merge(HardwareFingerprint detected,
      Map<String, Object> callerMetadata) {
    if (callerMetadata != null && callerMetadata.containsKey(KEY)) {
      throw new IllegalArgumentException("The metadata key '" + KEY + "' is reserved for the"
          + " fingerprint description the SDK writes on activation; remove it from the metadata"
          + " passed to the machine options.");
    }
    Map<String, Object> described = new LinkedHashMap<>();
    if (detected == null) {
      described.put("scheme", CUSTOM_SCHEME);
    } else {
      described.put("scheme", HardwareFingerprint.SCHEME);
      described.put("source", detected.source().label());
      described.put("strength", detected.strength().label());
    }
    return withDescription(described, callerMetadata);
  }

  /**
   * As {@link #merge} for a fingerprint derived from an installation identity.
   *
   * @throws IllegalArgumentException when the metadata holds the reserved key
   */
  public static Map<String, Object> mergeInstallation(Map<String, Object> callerMetadata) {
    if (callerMetadata != null && callerMetadata.containsKey(KEY)) {
      throw new IllegalArgumentException("The metadata key '" + KEY + "' is reserved for the"
          + " fingerprint description the SDK writes on activation; remove it from the metadata"
          + " passed to the machine options.");
    }
    Map<String, Object> described = new LinkedHashMap<>();
    described.put("scheme", "tamga-install-v1");
    described.put("source", "installation-id");
    return withDescription(described, callerMetadata);
  }

  private static Map<String, Object> withDescription(Map<String, Object> described,
      Map<String, Object> callerMetadata) {
    Map<String, Object> merged = new LinkedHashMap<>();
    if (callerMetadata != null) {
      merged.putAll(callerMetadata);
    }
    merged.put(KEY, described);
    return merged;
  }
}
