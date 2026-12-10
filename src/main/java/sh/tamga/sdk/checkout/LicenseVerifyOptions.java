package sh.tamga.sdk.checkout;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * What an application requires of a {@code .lic} file beyond "the signature is good".
 *
 * <p>An account has one signing key set, shared by every product it sells, so a valid signature
 * says only that <em>some</em> license of the account was issued. Everything else a caller depends
 * on is one of these options -- and the checks the defaults do enforce are the ones a verifier
 * cannot sensibly turn off (the file's own suspended flag and expiry).
 *
 * <p>The recommended configuration, which this type does not default to only because turning it on
 * rejects files an older server issued:
 *
 * <pre>{@code
 * LicenseVerifyOptions.builder()
 *     .expectedProductId(MY_PRODUCT_ID)
 *     .requireEncrypted(true)
 *     .requireExpiry(true)
 *     .build();
 * }</pre>
 *
 * <p>Instances are immutable. Each option, with the error it raises, is documented on its builder
 * method.
 */
public final class LicenseVerifyOptions {

  private static final LicenseVerifyOptions DEFAULTS = builder().build();

  private final String expectedProductId;
  private final Set<String> expectedPolicyIds;
  private final boolean requireEncrypted;
  private final boolean requireExpiry;
  private final boolean enforceLicenseState;
  private final List<String> requiredEntitlements;
  private final LongSupplier clock;

  private LicenseVerifyOptions(Builder builder) {
    this.expectedProductId = builder.expectedProductId;
    this.expectedPolicyIds = builder.expectedPolicyIds == null ? null
        : Collections.unmodifiableSet(new LinkedHashSet<>(builder.expectedPolicyIds));
    this.requireEncrypted = builder.requireEncrypted;
    this.requireExpiry = builder.requireExpiry;
    this.enforceLicenseState = builder.enforceLicenseState;
    this.requiredEntitlements = builder.requiredEntitlements == null ? null
        : Collections.unmodifiableList(new ArrayList<>(builder.requiredEntitlements));
    this.clock = builder.clock;
  }

  /** The defaults: only license-state enforcement is on. */
  public static LicenseVerifyOptions defaults() {
    return DEFAULTS;
  }

  /** Starts a builder with the defaults. */
  public static Builder builder() {
    return new Builder();
  }

  /** Returns a builder seeded from these options. */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.expectedProductId = expectedProductId;
    builder.expectedPolicyIds = expectedPolicyIds;
    builder.requireEncrypted = requireEncrypted;
    builder.requireExpiry = requireExpiry;
    builder.enforceLicenseState = enforceLicenseState;
    builder.requiredEntitlements = requiredEntitlements;
    builder.clock = clock;
    return builder;
  }

  /**
   * Returns the product id the file must belong to, or {@code null}.
   */
  public String expectedProductId() {
    return expectedProductId;
  }

  /** The accepted policy ids, or {@code null} when any policy is accepted. */
  public Set<String> expectedPolicyIds() {
    return expectedPolicyIds;
  }

  /**
   * Returns whether a plain file is rejected.
   */
  public boolean requireEncrypted() {
    return requireEncrypted;
  }

  /**
   * Returns whether a file without an {@code exp} claim is rejected.
   */
  public boolean requireExpiry() {
    return requireExpiry;
  }

  /**
   * Returns whether suspended and expired licenses are refused.
   */
  public boolean enforceLicenseState() {
    return enforceLicenseState;
  }

  /** The entitlement codes that must be present, or {@code null} when none are required. */
  public List<String> requiredEntitlements() {
    return requiredEntitlements;
  }

  /** The current time in unix seconds, from the injected clock or the system clock. */
  long now() {
    long now = clock == null ? System.currentTimeMillis() / 1000L : clock.getAsLong();
    // Fail closed: a negative clock would make every expiry check pass.
    if (now < 0) {
      throw new IllegalStateException("The verification clock returned a negative time: " + now
          + ".");
    }
    return now;
  }

  /** Builds {@link LicenseVerifyOptions}. */
  public static final class Builder {
    private String expectedProductId;
    private Set<String> expectedPolicyIds;
    private boolean requireEncrypted;
    private boolean requireExpiry;
    private boolean enforceLicenseState = true;
    private List<String> requiredEntitlements;
    private LongSupplier clock;

    private Builder() {
    }

    /**
     * Requires the file's signed {@code product_id} to equal this value; a different one raises
     * {@code ProductMismatchException} ({@code PRODUCT_MISMATCH}). Default: not checked.
     */
    public Builder expectedProductId(String value) {
      this.expectedProductId = value;
      return this;
    }

    /**
     * Requires the file's signed {@code policy_id} to be one of these; otherwise {@code
     * PolicyMismatchException} ({@code POLICY_MISMATCH}). Default: not checked.
     */
    public Builder expectedPolicyIds(Collection<String> values) {
      this.expectedPolicyIds = values == null ? null : new LinkedHashSet<>(values);
      return this;
    }

    /**
     * Rejects a plain ({@code base64+...}) file with {@code EncryptionRequiredException}
     * ({@code ENCRYPTION_REQUIRED}), before anything is decoded. A plain file can be read by
     * anyone holding it. Default {@code false}; <b>set it to {@code true}</b>.
     */
    public Builder requireEncrypted(boolean value) {
      this.requireEncrypted = value;
      return this;
    }

    /**
     * Rejects a file with no signed {@code exp} claim, with {@code ExpiryRequiredException}
     * ({@code EXPIRY_REQUIRED}). Such a file never lapses by itself. Default {@code false}.
     */
    public Builder requireExpiry(boolean value) {
      this.requireExpiry = value;
      return this;
    }

    /**
     * Enforces the license's own signed state: {@code suspended} raises {@code
     * LicenseSuspendedException}; an {@code expiry} more than 60 seconds in the past raises {@code
     * LicenseExpiredException}. Both carry the verified license and claims, so an application with
     * a grace period can catch them and keep reading the signed limits. Default <b>{@code
     * true}</b>.
     */
    public Builder enforceLicenseState(boolean value) {
      this.enforceLicenseState = value;
      return this;
    }

    /**
     * Requires these entitlement codes in the file's signed {@code entitlements} list: a missing
     * one raises {@code EntitlementsMissingException}; a file with no such list (an older server)
     * raises {@code EntitlementsUnavailableException} -- it fails closed. Default: none required.
     */
    public Builder requiredEntitlements(Collection<String> values) {
      this.requiredEntitlements = values == null ? null : new ArrayList<>(values);
      return this;
    }

    /**
     * Uses this clock (unix seconds) for every time check. Pass a server-derived or otherwise
     * trusted time to defeat a user winding the system clock back. Default: the system clock.
     */
    public Builder clock(LongSupplier unixSeconds) {
      this.clock = Objects.requireNonNull(unixSeconds, "clock");
      return this;
    }

    /** Fixes the time used for every check; for tests and callers with a captured timestamp. */
    public Builder nowUnixSeconds(long unixSeconds) {
      if (unixSeconds < 0) {
        throw new IllegalArgumentException(
            "nowUnixSeconds must not be negative; got " + unixSeconds + ".");
      }
      this.clock = () -> unixSeconds;
      return this;
    }

    /**
     * Builds the immutable options.
     */
    public LicenseVerifyOptions build() {
      return new LicenseVerifyOptions(this);
    }
  }
}
