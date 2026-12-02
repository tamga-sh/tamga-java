package sh.tamga.sdk.fingerprint;

/** Reads one source on one platform. Implementations never throw for an expected failure. */
interface PlatformReader {

  /** Returns the source's normalised, placeholder-gated value, or the reason it has none. */
  ReadResult read(Source source);
}
