package sh.tamga.sdk.offline;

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
  public String toString() {
    return "DeactivationReceipt{jti=" + jti + ", request=" + request + "}";
  }
}
