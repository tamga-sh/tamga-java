package sh.tamga.sdk.offline;

import java.util.Objects;

/** A deactivation request, with the id of the bundle whose seat it frees. */
public final class DeactivationReceipt {

  private final String jti;
  private final OfflineRequest request;
  private final long createdAt;

  DeactivationReceipt(String jti, OfflineRequest request, long createdAt) {
    this.jti = jti;
    this.request = request;
    this.createdAt = createdAt;
  }

  /** The handed-back bundle's id: the key for {@link OfflineActivator#clearDeactivationReceipt}. */
  public String jti() {
    return jti;
  }

  /**
   * When the request was made, Unix seconds. The server refuses a request older than 30 days, so
   * a receipt that is shown again after 7 days is re-made first: this is the time of the latest
   * make, and the request's nonce changes with it.
   */
  public long createdAt() {
    return createdAt;
  }

  /** The request to carry to the page. */
  public OfflineRequest request() {
    return request;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (other == null || getClass() != other.getClass()) {
      return false;
    }
    DeactivationReceipt that = (DeactivationReceipt) other;
    return Objects.equals(jti, that.jti)
        && Objects.equals(request, that.request)
        && Objects.equals(createdAt, that.createdAt);
  }

  @Override
  public int hashCode() {
    return Objects.hash(jti, request, createdAt);
  }

  @Override
  public String toString() {
    return "DeactivationReceipt{jti=" + jti + ", request=" + request + "}";
  }
}
