package sh.tamga.sdk.fingerprint;

import java.util.Objects;

/**
 * What a parser or a read produced: a normalised value, or the one reason there is none, plus the
 * operating-system error code when the reason is {@link Reason#IO_ERROR} and the OS supplied one.
 *
 * <p>Carries no value read from the machine except a successful, already-normalised one.
 */
final class Outcome {

  private static final Outcome MISSING = new Outcome(null, Reason.MISSING, null);
  private static final Outcome PLACEHOLDER = new Outcome(null, Reason.PLACEHOLDER, null);

  private final String value;
  private final Reason reason;
  private final Integer osErrorCode;

  private Outcome(String value, Reason reason, Integer osErrorCode) {
    this.value = value;
    this.reason = reason;
    this.osErrorCode = osErrorCode;
  }

  static Outcome ofValue(String value) {
    return new Outcome(Objects.requireNonNull(value, "value"), null, null);
  }

  static Outcome ofReason(Reason reason) {
    switch (Objects.requireNonNull(reason, "reason")) {
      case MISSING:
        return MISSING;
      case PLACEHOLDER:
        return PLACEHOLDER;
      default:
        return new Outcome(null, reason, null);
    }
  }

  static Outcome ioError(Integer osErrorCode) {
    return new Outcome(null, Reason.IO_ERROR, osErrorCode);
  }

  /**
   * Normalised text through the placeholder gate: {@code null} is {@code missing}, a listed filler
   * is {@code placeholder}, anything else is the value.
   */
  static Outcome gated(String normalised) {
    if (normalised == null) {
      return MISSING;
    }
    return Placeholders.isPlaceholder(normalised) ? PLACEHOLDER : ofValue(normalised);
  }

  boolean isValue() {
    return value != null;
  }

  /** The value, or {@code null} when {@link #reason()} says why there is none. */
  String value() {
    return value;
  }

  /** The reason, or {@code null} when there is a value. */
  Reason reason() {
    return reason;
  }

  Integer osErrorCode() {
    return osErrorCode;
  }
}
