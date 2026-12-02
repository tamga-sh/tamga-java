package sh.tamga.sdk.fingerprint;

/** Reads one source on one platform. Implementations never throw for an expected failure. */
interface PlatformReader {

  /** Returns the source's normalised, placeholder-gated value, or the reason it has none. */
  ReadResult read(Source source);

  /**
   * Returns what to tell the caller when this reader has no way to read hardware at all on this
   * platform (the JNA-backed reader without JNA), or {@code null} when it does. In that case the
   * default order has nothing to try; a pinned source is still tried and reports the hint.
   */
  default String unavailableHint() {
    return null;
  }
}
