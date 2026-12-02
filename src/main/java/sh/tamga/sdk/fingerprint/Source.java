package sh.tamga.sdk.fingerprint;

/**
 * Where a hardware fingerprint's value was read from.
 *
 * <p>A fingerprint is built from exactly one source, never a hash of several, so a harmless
 * hardware change costs a seat only when it touches that one source. The labels are stable wire
 * strings: a new source gets a new label and an existing label never changes meaning.
 */
public enum Source {

  /** The SMBIOS system UUID. Windows by default; Linux only when the caller pins it. */
  SMBIOS_SYSTEM_UUID("smbios-system-uuid", Strength.HARDWARE),

  /**
   * An SMBIOS serial number. Windows (system serial, then baseboard serial), macOS
   * ({@code IOPlatformSerialNumber}), and Linux only when the caller pins it.
   */
  SMBIOS_SERIAL("smbios-serial", Strength.HARDWARE),

  /** The macOS {@code IOPlatformUUID}. */
  PLATFORM_UUID("platform-uuid", Strength.HARDWARE),

  /** The serial number of the disk the operating system boots from. Linux and Windows. */
  BOOT_DISK_SERIAL("boot-disk-serial", Strength.HARDWARE),

  /** The permanent MAC address of a physical network adapter. Linux and Windows. */
  PERMANENT_MAC("permanent-mac", Strength.HARDWARE_WEAK),

  /**
   * An operating-system install id: {@code /etc/machine-id} on Linux, {@code MachineGuid} on
   * Windows. Refused unless the caller opts in, because a disk image copies it.
   */
  OS_MACHINE_ID("os-machine-id", Strength.OS_INSTALL);

  private final String label;
  private final Strength strength;

  Source(String label, Strength strength) {
    this.label = label;
    this.strength = strength;
  }

  /**
   * Returns the wire string, for example {@code "boot-disk-serial"}.
   *
   * @return the stable wire string
   */
  public String label() {
    return label;
  }

  /**
   * Returns how hard a fingerprint from this source is to carry to another machine.
   *
   * @return the strength
   */
  public Strength strength() {
    return strength;
  }

  /**
   * Looks a source up by its wire string, as an application does with the label it stored after
   * its first activation.
   *
   * @param label the wire string, for example the one stored after the first activation
   * @return the source with that label
   * @throws IllegalArgumentException if no source has that label
   */
  public static Source fromLabel(String label) {
    for (Source source : values()) {
      if (source.label.equals(label)) {
        return source;
      }
    }
    throw new IllegalArgumentException("Unknown fingerprint source label.");
  }
}
