package sh.tamga.sdk.model;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Request options for {@code TamgaClient.listReleases}: offset pagination plus the collection's
 * filters. Unset filters are left out of the query string. The setters reject {@code null}.
 */
public final class ReleaseListOptions {

  private final int pageNumber;
  private final int pageSize;
  private final String productId;
  private final String channel;
  private final String status;

  private ReleaseListOptions(int pageNumber, int pageSize, String productId, String channel,
      String status) {
    this.pageNumber = pageNumber;
    this.pageSize = pageSize;
    this.productId = productId;
    this.channel = channel;
    this.status = status;
  }

  /** Returns options for the first page of every release the credential may see. */
  public static ReleaseListOptions defaults() {
    return new ReleaseListOptions(0, 0, null, null, null);
  }

  /** Returns a copy requesting a 1-based page number; non-positive means the first page. */
  public ReleaseListOptions page(int value) {
    return new ReleaseListOptions(value, pageSize, productId, channel, status);
  }

  /** Returns a copy requesting a page size; non-positive means 100, the server's maximum. */
  public ReleaseListOptions size(int value) {
    return new ReleaseListOptions(pageNumber, value, productId, channel, status);
  }

  /** Returns a copy restricted to one product ({@code filter[product]}). */
  public ReleaseListOptions productId(String value) {
    return new ReleaseListOptions(pageNumber, pageSize,
        Objects.requireNonNull(value, "productId"), channel, status);
  }

  /** Returns a copy restricted to one channel ({@code filter[channel]}). */
  public ReleaseListOptions channel(String value) {
    return new ReleaseListOptions(pageNumber, pageSize, productId,
        Objects.requireNonNull(value, "channel"), status);
  }

  /** Returns a copy restricted to one status, such as {@code PUBLISHED}. */
  public ReleaseListOptions status(String value) {
    return new ReleaseListOptions(pageNumber, pageSize, productId, channel,
        Objects.requireNonNull(value, "status"));
  }

  /** Returns the requested page size, or {@code 0} to accept this client's default. */
  public int pageSize() {
    return pageSize;
  }

  /** Renders these options as query parameters, sending {@code effectiveSize} as the size. */
  public Map<String, String> toQuery(int effectiveSize) {
    Map<String, String> query = new LinkedHashMap<>();
    query.put("page[number]", Integer.toString(pageNumber > 0 ? pageNumber : 1));
    query.put("page[size]", Integer.toString(effectiveSize));
    if (productId != null) {
      query.put("filter[product]", productId);
    }
    if (channel != null) {
      query.put("filter[channel]", channel);
    }
    if (status != null) {
      query.put("filter[status]", status);
    }
    return query;
  }
}
