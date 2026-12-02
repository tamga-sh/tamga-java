package sh.tamga.sdk.fingerprint;

import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

/**
 * One source that was tried and produced no usable value, and the single reason why.
 *
 * <p>Carries no value read from the machine: not a path, not a partial serial. The optional OS
 * error code and the optional hint are the only free-form parts, and both are constants of this
 * SDK or numbers from the operating system.
 */
public final class SourceFailure implements java.io.Serializable {

  private static final long serialVersionUID = 1L;

  /** The source that was tried. */
  private final Source source;

  /** Why it produced no usable value. */
  private final Reason reason;

  /** The operating-system error code, or {@code null} when there is none. */
  private final Integer osErrorCode;

  /** What to do about it, or {@code null}. */
  private final String hint;

  SourceFailure(Source source, Reason reason, Integer osErrorCode, String hint) {
    this.source = Objects.requireNonNull(source, "source");
    this.reason = Objects.requireNonNull(reason, "reason");
    this.osErrorCode = osErrorCode;
    this.hint = hint;
  }

  static SourceFailure of(Source source, Reason reason) {
    return new SourceFailure(source, reason, null, null);
  }

  static SourceFailure notOnThisPlatform(Source source, String hint) {
    return new SourceFailure(source, Reason.NOT_ON_THIS_PLATFORM, null, hint);
  }

  /**
   * Returns the source that was tried.
   *
   * @return the source
   */
  public Source source() {
    return source;
  }

  /**
   * Returns why it produced no usable value.
   *
   * @return the reason
   */
  public Reason reason() {
    return reason;
  }

  /**
   * Returns the operating-system error code, present only for {@link Reason#IO_ERROR}.
   *
   * @return the code, if the OS supplied one
   */
  public OptionalInt osErrorCode() {
    return osErrorCode == null ? OptionalInt.empty() : OptionalInt.of(osErrorCode);
  }

  /**
   * Returns what to do about it, when there is something to do. Present for a Windows or macOS
   * read on a JVM without JNA, where it names the Maven coordinates to add.
   *
   * @return the hint, if any
   */
  public Optional<String> hint() {
    return Optional.ofNullable(hint);
  }

  @Override
  public String toString() {
    StringBuilder out = new StringBuilder(source.label()).append(": ").append(reason.label());
    if (osErrorCode != null) {
      out.append(" (os error ").append(osErrorCode).append(')');
    }
    if (hint != null) {
      out.append(" - ").append(hint);
    }
    return out.toString();
  }
}
