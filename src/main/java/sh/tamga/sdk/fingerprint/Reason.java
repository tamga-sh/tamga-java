package sh.tamga.sdk.fingerprint;

/**
 * Why one fingerprint source produced no usable value.
 *
 * <p>Every failed read maps to exactly one reason. The wire strings are stable.
 */
public enum Reason {

  /** The source does not exist on this operating system. */
  NOT_ON_THIS_PLATFORM("not-on-this-platform"),

  /** The operating system refused the read ({@code EACCES}, {@code ERROR_ACCESS_DENIED}). */
  PERMISSION_DENIED("permission-denied"),

  /** The source exists, but this machine has no value for it, such as a disk without a serial. */
  MISSING("missing"),

  /** The value is a well-known filler that firmware vendors ship instead of a real identity. */
  PLACEHOLDER("placeholder"),

  /** Any other operating-system error. The failure carries the OS error code, never a value. */
  IO_ERROR("io-error");

  private final String label;

  Reason(String label) {
    this.label = label;
  }

  /**
   * Returns the wire string, for example {@code "permission-denied"}.
   *
   * @return the stable wire string
   */
  public String label() {
    return label;
  }
}
