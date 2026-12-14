package sh.tamga.sdk.offline;

import java.util.Objects;

/**
 * What a verified bundle says about itself: the signed envelope's claims, not the licence and
 * machine files inside it (those are on {@link VerifiedOffline}).
 */
public final class BundleInfo {

  private final RequestKind kind;
  private final String jti;
  private final long issuedAt;
  private final Long expiresAt;
  private final String keyId;
  private final String licenseId;
  private final String machineId;
  private final String requestNonce;
  private final String requestDigest;

  BundleInfo(RequestKind kind, String jti, long issuedAt, Long expiresAt, String keyId,
      String licenseId, String machineId, String requestNonce, String requestDigest) {
    this.kind = kind;
    this.jti = jti;
    this.issuedAt = issuedAt;
    this.expiresAt = expiresAt;
    this.keyId = keyId;
    this.licenseId = licenseId;
    this.machineId = machineId;
    this.requestNonce = requestNonce;
    this.requestDigest = requestDigest;
  }

  /** {@link RequestKind#ACTIVATE} or {@link RequestKind#RENEW}. */
  public RequestKind kind() {
    return kind;
  }

  /** The bundle's unique id; the key for {@link OfflineActivator#clearDeactivationReceipt}. */
  public String jti() {
    return jti;
  }

  /** When the server issued it, Unix seconds. */
  public long issuedAt() {
    return issuedAt;
  }

  /** When its files expire, Unix seconds; {@code null} for files that never do. */
  public Long expiresAt() {
    return expiresAt;
  }

  /**
   * The {@code kid} the bundle says signed it. Informational: the signature was checked against
   * every key of the trusted set and this value selected none of them.
   */
  public String keyId() {
    return keyId;
  }

  /** The licence the bundle is for. */
  public String licenseId() {
    return licenseId;
  }

  /** The machine the bundle is for. */
  public String machineId() {
    return machineId;
  }

  /** The nonce of the request it answers, verbatim. */
  public String requestNonce() {
    return requestNonce;
  }

  /** Lower-case hex SHA-256 of the text of the request it answers. */
  public String requestDigest() {
    return requestDigest;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (other == null || getClass() != other.getClass()) {
      return false;
    }
    BundleInfo that = (BundleInfo) other;
    return Objects.equals(kind, that.kind)
        && Objects.equals(jti, that.jti)
        && Objects.equals(issuedAt, that.issuedAt)
        && Objects.equals(expiresAt, that.expiresAt)
        && Objects.equals(keyId, that.keyId)
        && Objects.equals(licenseId, that.licenseId)
        && Objects.equals(machineId, that.machineId)
        && Objects.equals(requestNonce, that.requestNonce)
        && Objects.equals(requestDigest, that.requestDigest);
  }

  @Override
  public int hashCode() {
    return Objects.hash(kind, jti, issuedAt, expiresAt, keyId, licenseId, machineId,
        requestNonce, requestDigest);
  }

  @Override
  public String toString() {
    return "BundleInfo{kind=" + kind.wireName() + ", jti=" + jti + ", issuedAt=" + issuedAt
        + ", expiresAt=" + expiresAt + ", licenseId=" + licenseId + ", machineId=" + machineId
        + "}";
  }
}
