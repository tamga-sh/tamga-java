package sh.tamga.sdk.fingerprint;

import java.util.Map;
import java.util.Objects;

/**
 * A fingerprint detected from the machine's hardware: the value to send to the server, which
 * source it came from, and how hard it is to carry to another machine.
 *
 * <p>{@link #value()} is the SHA-256 hash that goes on the wire. The raw serial, UUID or MAC it was
 * derived from never leaves the detecting call, so there is nothing else here to leak, and
 * {@link #toString()} shows only the source and strength.
 *
 * <p>Instances come from {@link Detector#detect()}.
 */
public final class HardwareFingerprint {

  /** The scheme string every detected fingerprint carries; a rule change would change it. */
  public static final String SCHEME = "tamga-hw-v1";

  private final String value;
  private final Source source;

  HardwareFingerprint(String value, Source source) {
    this.value = Objects.requireNonNull(value, "value");
    this.source = Objects.requireNonNull(source, "source");
  }

  /**
   * Returns the fingerprint to send for the machine.
   *
   * @return 64 lowercase hex characters
   */
  public String value() {
    return value;
  }

  /**
   * Returns the source the value was read from. Store {@code source().label()} on first use.
   *
   * @return the source
   */
  public Source source() {
    return source;
  }

  /**
   * Returns how hard this fingerprint is to carry to another machine.
   *
   * @return the strength of the source
   */
  public Strength strength() {
    return source.strength();
  }

  /**
   * Returns the activation metadata that describes this fingerprint, as the
   * {@code metadata.fingerprint} object the server derives its machine columns from.
   *
   * <p>A new map on every call.
   *
   * @return a new map holding {@code fingerprint: {scheme, source, strength}}
   */
  public Map<String, Object> metadata() {
    return FingerprintMetadata.merge(this, null);
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof HardwareFingerprint)) {
      return false;
    }
    HardwareFingerprint that = (HardwareFingerprint) other;
    return value.equals(that.value) && source == that.source;
  }

  @Override
  public int hashCode() {
    return Objects.hash(value, source);
  }

  @Override
  public String toString() {
    return "HardwareFingerprint{source=" + source.label() + ", strength=" + strength().label()
        + "}";
  }
}
