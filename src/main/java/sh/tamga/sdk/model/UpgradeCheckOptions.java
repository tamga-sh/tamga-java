package sh.tamga.sdk.model;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Query parameters for the upgrade check -- "is there a newer build of this product for me?".
 *
 * <p>The server requires {@code product}, {@code platform}, {@code filetype} and {@code version},
 * and treats {@code channel}, {@code constraint} and {@code package} as optional.
 *
 * <p><b>{@code channel} is required here even though the server allows it to be omitted.</b>
 * Omitting it server-side does not mean "stable": it matches <em>every</em> channel, alpha and dev
 * included, so an updater that leaves it out can be offered a prerelease it was never meant to
 * see. Naming the channel at the API boundary makes that a decision rather than an accident.
 *
 * <p>{@code constraint} defaults server-side to patch-only ({@code ~x.y.z}) when it is absent, so
 * a caller who wants minor or major upgrades has to say so.
 *
 * <p>The query is not validated here: a missing or malformed parameter is {@code 400
 * INVALID_QUERY}, and a version with a {@code v} prefix is {@code 422 INVALID_VERSION}.
 *
 * <p>With the file type {@code oci} the check offers releases that carry a container image: the
 * platform is then {@code os[/arch[/variant]]}, such as {@code linux/amd64}, and
 * {@link #withPackageKey} narrows it to one package.
 */
public final class UpgradeCheckOptions {

  private final String productId;
  private final String platform;
  private final String filetype;
  private final String version;
  private final String channel;
  private final String constraint;
  private final String packageKey;

  @SuppressWarnings("checkstyle:ParameterNumber")
  private UpgradeCheckOptions(String productId, String platform, String filetype, String version,
      String channel, String constraint, String packageKey) {
    this.productId = productId;
    this.platform = platform;
    this.filetype = filetype;
    this.version = version;
    this.channel = channel;
    this.constraint = constraint;
    this.packageKey = packageKey;
  }

  /**
   * Creates options for a product, platform, file type, currently-installed version and channel.
   *
   * @param productId the product whose releases to search
   * @param platform the platform string the release was published for
   * @param filetype the artifact's file type key, such as {@code dmg} or {@code tar.gz}, or
   *     {@code oci} for image releases
   * @param version the version currently installed -- what a newer release is measured against
   * @param channel the release channel to search; see this class's note on why it is not optional
   */
  public static UpgradeCheckOptions of(String productId, String platform, String filetype,
      String version, String channel) {
    return new UpgradeCheckOptions(productId, platform, filetype, version, channel, null, null);
  }

  /**
   * Returns a copy carrying a semver range that bounds how far an upgrade may go, such as
   * {@code ^1.2.0}. Absent, the server allows patch releases only.
   */
  public UpgradeCheckOptions withConstraint(String value) {
    return new UpgradeCheckOptions(productId, platform, filetype, version, channel, value,
        packageKey);
  }

  /**
   * Returns a copy naming the package key whose image the release must carry; used with the file
   * type {@code oci}.
   *
   * @throws NullPointerException if {@code value} is {@code null}
   */
  public UpgradeCheckOptions withPackageKey(String value) {
    return new UpgradeCheckOptions(productId, platform, filetype, version, channel, constraint,
        Objects.requireNonNull(value, "packageKey"));
  }

  /** Returns the product id being checked. */
  public String productId() {
    return productId;
  }

  /** Returns the currently-installed version the check is measured against. */
  public String version() {
    return version;
  }

  /** Renders these options as query parameters, omitting an unset {@code constraint} or package. */
  public Map<String, String> toQuery() {
    Map<String, String> query = new LinkedHashMap<>();
    query.put("product", productId);
    query.put("platform", platform);
    query.put("filetype", filetype);
    query.put("version", version);
    query.put("channel", channel);
    if (constraint != null && !constraint.isEmpty()) {
      query.put("constraint", constraint);
    }
    if (packageKey != null && !packageKey.isEmpty()) {
      query.put("package", packageKey);
    }
    return query;
  }
}
