package sh.tamga.sdk.fingerprint;

/**
 * How hard a detected fingerprint is to carry from one machine to another.
 *
 * <p>The wire strings are stable: a new strength gets a new label and an existing label never
 * changes meaning.
 */
public enum Strength {

  /** Bound to the hardware itself: SMBIOS identity, a boot-disk serial, a platform UUID. */
  HARDWARE("hardware"),

  /** Bound to hardware that is cheap to replace or to spoof, such as a network adapter's MAC. */
  HARDWARE_WEAK("hardware-weak"),

  /** An operating-system install id. A plain disk image carries it to the clone. */
  OS_INSTALL("os-install");

  private final String label;

  Strength(String label) {
    this.label = label;
  }

  /**
   * Returns the wire string, for example {@code "hardware-weak"}.
   *
   * @return the stable wire string
   */
  public String label() {
    return label;
  }
}
