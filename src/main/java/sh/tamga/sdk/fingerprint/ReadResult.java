package sh.tamga.sdk.fingerprint;

/**
 * What reading one source produced: a normalised value that already passed the placeholder gate,
 * or the single failure that explains why there is none.
 */
final class ReadResult {

  private final String value;
  private final SourceFailure failure;

  private ReadResult(String value, SourceFailure failure) {
    this.value = value;
    this.failure = failure;
  }

  static ReadResult ofValue(String value) {
    return new ReadResult(value, null);
  }

  /** Wraps a parser's outcome for one source. */
  static ReadResult of(Source source, Outcome outcome) {
    if (outcome.isValue()) {
      return ofValue(outcome.value());
    }
    return ofFailure(new SourceFailure(source, outcome.reason(), outcome.osErrorCode(), null));
  }

  static ReadResult ofFailure(SourceFailure failure) {
    return new ReadResult(null, failure);
  }

  static ReadResult ofFailure(Source source, Reason reason) {
    return ofFailure(SourceFailure.of(source, reason));
  }

  /** The usable value, or {@code null} when {@link #failure()} says why there is none. */
  String value() {
    return value;
  }

  /** The failure, or {@code null} when there is a value. */
  SourceFailure failure() {
    return failure;
  }

  boolean isValue() {
    return value != null;
  }
}
