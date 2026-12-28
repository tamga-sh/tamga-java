package sh.tamga.sdk.model;

/** The result of a download whose bytes passed every check the artifact allows. */
public final class ArtifactDownload {

  private final Artifact artifact;
  private final long bytesWritten;
  private final boolean checksumVerified;

  /** Creates a result. */
  public ArtifactDownload(Artifact artifact, long bytesWritten, boolean checksumVerified) {
    this.artifact = artifact;
    this.bytesWritten = bytesWritten;
    this.checksumVerified = checksumVerified;
  }

  /** The artifact that was downloaded. */
  public Artifact artifact() {
    return artifact;
  }

  /** How many bytes were written. */
  public long bytesWritten() {
    return bytesWritten;
  }

  /**
   * Whether a published checksum was compared. Always {@code true} for a download made by this
   * SDK: an artifact without a checksum is refused.
   */
  public boolean checksumVerified() {
    return checksumVerified;
  }
}
