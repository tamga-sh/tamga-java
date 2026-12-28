package sh.tamga.sdk.model;

import java.util.Objects;

/**
 * How far a machine's fingerprint can be trusted to identify the hardware, as the <b>server</b>
 * rates it ({@code fingerprint_strength} on a machine, {@code fingerprint_min_strength} on a
 * policy, {@code filter[fingerprint_strength]} on the machine list).
 *
 * <p>Distinct from {@link sh.tamga.sdk.fingerprint.Strength}, which is what this SDK
 * <em>claims</em> in {@code metadata.fingerprint} when it activates. The server does not trust that
 * claim: it rates the machine from the source label alone, in the upper-case spelling below.
 *
 * <p>A class rather than an enum so that a level a newer server adds keeps its string:
 * {@link #of(String)} turns any other wire value into an instance for which {@link #isKnown()} is
 * {@code false} and {@link #wireValue()} is the original text, and such a value never makes a whole
 * machine or policy undecodable. Compare with {@link #equals(Object)} (or against the constants),
 * not with {@code ==}, because an unknown level is a fresh instance.
 *
 * <p>There is deliberately no ordering here: whether a machine is below its policy's minimum is the
 * server's verdict, {@link Machine#fingerprintBelowMinimum()}, and a client-side re-derivation
 * would have to guess where an unknown level ranks.
 */
public final class FingerprintStrength {

  /**
   * Read from firmware or the boot disk: {@code smbios-system-uuid}, {@code smbios-serial},
   * {@code platform-uuid} or {@code boot-disk-serial}.
   */
  public static final FingerprintStrength HARDWARE = new FingerprintStrength("HARDWARE");

  /** Real hardware, but easy to change: {@code permanent-mac}. */
  public static final FingerprintStrength HARDWARE_WEAK =
      new FingerprintStrength("HARDWARE_WEAK");

  /**
   * An id the operating system generated at install time ({@code os-machine-id}): it survives
   * neither a reinstall nor a cloned disk.
   */
  public static final FingerprintStrength OS_INSTALL = new FingerprintStrength("OS_INSTALL");

  /** A random id kept with the application's data: {@code installation-id}. */
  public static final FingerprintStrength INSTALLATION =
      new FingerprintStrength("INSTALLATION");

  /** A fingerprint the vendor chose. The server can say nothing about it. */
  public static final FingerprintStrength CUSTOM = new FingerprintStrength("CUSTOM");

  /**
   * The activation reported no provenance, or the machine predates it. The server cannot say
   * anything about it either. Also what a response that lacks the attribute decodes to.
   */
  public static final FingerprintStrength UNREPORTED = new FingerprintStrength("UNREPORTED");

  private final String wireValue;

  private FingerprintStrength(String wireValue) {
    this.wireValue = wireValue;
  }

  /**
   * Returns the strength for a wire value: the matching constant for one of the six known
   * spellings, otherwise a new instance that keeps the string.
   *
   * @throws NullPointerException if {@code wireValue} is {@code null}
   */
  public static FingerprintStrength of(String wireValue) {
    Objects.requireNonNull(wireValue, "wireValue");
    switch (wireValue) {
      case "HARDWARE":
        return HARDWARE;
      case "HARDWARE_WEAK":
        return HARDWARE_WEAK;
      case "OS_INSTALL":
        return OS_INSTALL;
      case "INSTALLATION":
        return INSTALLATION;
      case "CUSTOM":
        return CUSTOM;
      case "UNREPORTED":
        return UNREPORTED;
      default:
        return new FingerprintStrength(wireValue);
    }
  }

  /**
   * Returns the wire spelling ({@code "HARDWARE"}, {@code "HARDWARE_WEAK"}, {@code "OS_INSTALL"},
   * {@code "CUSTOM"}, {@code "UNREPORTED"}), or the unrecognised string itself.
   *
   * <p>This is what {@code filter[fingerprint_strength]} takes.
   */
  public String wireValue() {
    return wireValue;
  }

  /** Returns {@code true} for one of the six levels this SDK knows, {@code false} otherwise. */
  public boolean isKnown() {
    return this == HARDWARE || this == HARDWARE_WEAK || this == OS_INSTALL || this == CUSTOM
        || this == INSTALLATION
        || this == UNREPORTED;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    return other instanceof FingerprintStrength
        && wireValue.equals(((FingerprintStrength) other).wireValue);
  }

  @Override
  public int hashCode() {
    return wireValue.hashCode();
  }

  @Override
  public String toString() {
    return wireValue;
  }
}
