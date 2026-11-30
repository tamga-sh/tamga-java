package sh.tamga.sdk;

import java.util.function.BiConsumer;
import okhttp3.HttpUrl;
import okhttp3.Request;

/**
 * The {@link AuthTransport} every factory on that interface returns.
 *
 * <p>Exists for two reasons a bare lambda cannot serve. {@link #toString()} is fixed to print the
 * scheme and never the credential, so an auth transport that ends up in a log line, a debugger
 * watch or an exception message does not leak it. And {@link #isLicenseKey()} lets the client tell
 * a license-key credential from a vendor token without parsing a header.
 */
final class CredentialAuth implements AuthTransport {

  private final String scheme;
  private final boolean licenseKey;
  private final BiConsumer<HttpUrl.Builder, Request.Builder> applier;

  CredentialAuth(String scheme, boolean licenseKey,
      BiConsumer<HttpUrl.Builder, Request.Builder> applier) {
    this.scheme = scheme;
    this.licenseKey = licenseKey;
    this.applier = applier;
  }

  @Override
  public void apply(HttpUrl.Builder urlBuilder, Request.Builder requestBuilder) {
    applier.accept(urlBuilder, requestBuilder);
  }

  /** Whether the credential is a license key (as opposed to a vendor token or a login). */
  boolean isLicenseKey() {
    return licenseKey;
  }

  @Override
  public String toString() {
    return "AuthTransport{scheme=" + scheme + ", credential=***}";
  }
}
