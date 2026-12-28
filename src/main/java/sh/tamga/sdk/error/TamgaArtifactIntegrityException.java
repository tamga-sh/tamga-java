package sh.tamga.sdk.error;

/**
 * Downloaded bytes do not match what the artifact publishes, or the artifact publishes a checksum
 * this SDK cannot verify. Discard anything written from the download.
 */
public final class TamgaArtifactIntegrityException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  /** What did not hold. */
  public enum Failure {
    /** The body is shorter or longer than the published {@code filesize}. */
    SIZE_MISMATCH,
    /** The digest of the body differs from the published {@code checksum}. */
    CHECKSUM_MISMATCH,
    /** A checksum is published that is not a SHA-256, SHA-384 or SHA-512 digest. */
    UNSUPPORTED_CHECKSUM,
    /** The artifact publishes no {@code checksum}, so its bytes cannot be verified. */
    MISSING_CHECKSUM
  }

  private final Failure failure;
  private final String artifactId;

  /** Creates the exception. */
  public TamgaArtifactIntegrityException(Failure failure, String artifactId, String message) {
    super(message);
    this.failure = failure;
    this.artifactId = artifactId;
  }

  /** What did not hold. */
  public Failure failure() {
    return failure;
  }

  /** The artifact whose download failed the check. */
  public String artifactId() {
    return artifactId;
  }
}
