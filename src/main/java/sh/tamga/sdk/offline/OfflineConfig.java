package sh.tamga.sdk.offline;

import java.util.function.LongSupplier;
import sh.tamga.sdk.checkout.LicenseVerifyOptions;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.fingerprint.FingerprintMetadata;
import sh.tamga.sdk.fingerprint.HardwareFingerprint;

/**
 * What an {@link OfflineActivator} needs: who it activates, against which keys, and where it
 * keeps its state. Build one with {@link #builder()}.
 *
 * <p>The licence key is a credential. {@link #toString()} never shows it, and neither does any
 * exception this module raises.
 */
public final class OfflineConfig {

  /** The shortest rollback tolerance, seconds. */
  public static final long MIN_ROLLBACK_TOLERANCE_SECONDS = 60;
  /** The longest rollback tolerance, seconds. */
  public static final long MAX_ROLLBACK_TOLERANCE_SECONDS = 3600;
  /** The rollback tolerance when none is set, seconds. */
  public static final long DEFAULT_ROLLBACK_TOLERANCE_SECONDS = 300;

  private final String accountId;
  private final String productId;
  private final String licenseId;
  private final String licenseKey;
  private final String fingerprint;
  private final String fingerprintScheme;
  private final String fingerprintSource;
  private final SigningKeySet trustedKeys;
  private final StateBackend state;
  private final LicenseVerifyOptions verifyOptions;
  private final long rollbackToleranceSeconds;
  private final String pageBaseUrl;
  private final LongSupplier clock;

  private OfflineConfig(Builder b) {
    this.accountId = b.accountId;
    this.productId = b.productId;
    this.licenseId = b.licenseId;
    this.licenseKey = b.licenseKey;
    this.fingerprint = b.fingerprint;
    this.fingerprintScheme = b.fingerprintScheme;
    this.fingerprintSource = b.fingerprintSource;
    this.trustedKeys = b.trustedKeys;
    this.state = b.state;
    this.verifyOptions = b.verifyOptions;
    this.rollbackToleranceSeconds = b.rollbackToleranceSeconds;
    this.pageBaseUrl = b.pageBaseUrl;
    this.clock = b.clock;
  }

  /** Starts a configuration. */
  public static Builder builder() {
    return new Builder();
  }

  String accountId() {
    return accountId;
  }

  String productId() {
    return productId;
  }

  String licenseId() {
    return licenseId;
  }

  String licenseKey() {
    return licenseKey;
  }

  String fingerprint() {
    return fingerprint;
  }

  String fingerprintScheme() {
    return fingerprintScheme;
  }

  String fingerprintSource() {
    return fingerprintSource;
  }

  SigningKeySet trustedKeys() {
    return trustedKeys;
  }

  StateBackend state() {
    return state;
  }

  LicenseVerifyOptions verifyOptions() {
    return verifyOptions;
  }

  long rollbackToleranceSeconds() {
    return rollbackToleranceSeconds;
  }

  String pageBaseUrl() {
    return pageBaseUrl;
  }

  LongSupplier clock() {
    return clock;
  }

  @Override
  public String toString() {
    return "OfflineConfig{accountId=" + accountId + ", productId=" + productId + ", licenseId="
        + licenseId + ", licenseKey=<redacted>, fingerprint=<redacted>, rollbackToleranceSeconds="
        + rollbackToleranceSeconds + "}";
  }

  /** Builds an {@link OfflineConfig}; {@link #build()} refuses an unusable one. */
  public static final class Builder {
    private String accountId;
    private String productId;
    private String licenseId;
    private String licenseKey;
    private String fingerprint;
    private String fingerprintScheme;
    private String fingerprintSource;
    private SigningKeySet trustedKeys;
    private StateBackend state;
    private LicenseVerifyOptions verifyOptions = LicenseVerifyOptions.defaults();
    private long rollbackToleranceSeconds = DEFAULT_ROLLBACK_TOLERANCE_SECONDS;
    private String pageBaseUrl;
    private LongSupplier clock = () -> System.currentTimeMillis() / 1000L;

    private Builder() {
    }

    /** The account the licence belongs to, a lower-case UUID. Required. */
    public Builder accountId(String value) {
      this.accountId = value;
      return this;
    }

    /** The product being activated, a lower-case UUID. Required. */
    public Builder productId(String value) {
      this.productId = value;
      return this;
    }

    /**
     * The licence being activated, a lower-case UUID. Optional: set, a bundle for another licence
     * is refused ({@code LicenseMismatchException}); unset, the first bundle decides.
     */
    public Builder licenseId(String value) {
      this.licenseId = value;
      return this;
    }

    /** The licence key. Required; it seals the state and decrypts the bundle's files. */
    public Builder licenseKey(String value) {
      this.licenseKey = value;
      return this;
    }

    /** The detected hardware fingerprint of this device. Required (this or the next form). */
    public Builder fingerprint(HardwareFingerprint value) {
      this.fingerprint = value.value();
      this.fingerprintScheme = HardwareFingerprint.SCHEME;
      this.fingerprintSource = value.source().label();
      return this;
    }

    /** A fingerprint the application computes itself (scheme {@code custom}). */
    public Builder fingerprint(String value) {
      this.fingerprint = value;
      this.fingerprintScheme = FingerprintMetadata.CUSTOM_SCHEME;
      this.fingerprintSource = null;
      return this;
    }

    /**
     * The account's ML-DSA-87 public keys compiled into this build. Required. A bundle is
     * imported only if one of its <em>active</em> keys signed it; an installed one keeps verifying
     * under a retired key.
     */
    public Builder trustedKeys(SigningKeySet value) {
      this.trustedKeys = value;
      return this;
    }

    /**
     * Where the sealed state lives. Default: a {@link FileStateBackend} in the platform's default
     * directory, which {@link #build()} refuses on a platform with none (Android).
     */
    public Builder state(StateBackend value) {
      this.state = value;
      return this;
    }

    /**
     * How the licence and machine files are checked. Encryption is always required, and the
     * expected product is always this configuration's: options naming another product are refused.
     */
    public Builder verifyOptions(LicenseVerifyOptions value) {
      this.verifyOptions = value;
      return this;
    }

    /** How far the clock may trail the highest time seen before {@code CLOCK_ROLLBACK}. */
    public Builder rollbackToleranceSeconds(long value) {
      this.rollbackToleranceSeconds = value;
      return this;
    }

    /** The activation page's base URL; requests then carry a link. */
    public Builder pageBaseUrl(String value) {
      this.pageBaseUrl = value;
      return this;
    }

    /** The clock, Unix seconds. Default: the system clock. */
    public Builder clock(LongSupplier value) {
      this.clock = value;
      return this;
    }

    /**
     * Builds the configuration.
     *
     * @throws IllegalArgumentException when something required is missing or unusable.
     */
    public OfflineConfig build() {
      require(Ids.isCanonical(accountId), "accountId must be a lower-case UUID");
      require(Ids.isCanonical(productId), "productId must be a lower-case UUID");
      require(licenseId == null || Ids.isCanonical(licenseId),
          "licenseId must be a lower-case UUID");
      require(licenseKey != null && !licenseKey.isEmpty(), "licenseKey is required");
      require(fingerprint != null && !fingerprint.isEmpty(), "fingerprint is required");
      require(trustedKeys != null && !trustedKeys.isEmpty(),
          "trustedKeys must hold at least one public key");
      require(verifyOptions != null, "verifyOptions must not be null");
      require(clock != null, "clock must not be null");
      require(rollbackToleranceSeconds >= MIN_ROLLBACK_TOLERANCE_SECONDS
          && rollbackToleranceSeconds <= MAX_ROLLBACK_TOLERANCE_SECONDS,
          "rollbackToleranceSeconds must be between 60 and 3600");
      require(verifyOptions.expectedProductId() == null
          || verifyOptions.expectedProductId().equals(productId),
          "verifyOptions expect a different product than productId");
      require(pageBaseUrl == null || isOriginLike(pageBaseUrl),
          "pageBaseUrl must be an http(s) URL without query or fragment");
      if (state == null) {
        state = FileStateBackend.withDefaultDirectory(accountId, productId).orElseThrow(
            () -> new IllegalArgumentException(
                "no default state directory on this platform: pass a state backend"));
      }
      return new OfflineConfig(this);
    }

    private static boolean isOriginLike(String url) {
      String lower = url.toLowerCase(java.util.Locale.ROOT);
      if (!(lower.startsWith("https://") || lower.startsWith("http://"))
          || url.indexOf('#') >= 0 || url.indexOf('?') >= 0) {
        return false;
      }
      return url.codePoints().noneMatch(FreeText::isWhiteSpace);
    }

    private static void require(boolean condition, String message) {
      if (!condition) {
        throw new IllegalArgumentException(message);
      }
    }
  }
}
