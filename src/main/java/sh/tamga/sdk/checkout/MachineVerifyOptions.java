package sh.tamga.sdk.checkout;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * What an application requires of a {@code .machine} file beyond "the signature is good".
 *
 * <p>Unlike a license file, a machine file names no product, so product binding goes through the
 * license file it is paired with -- see {@link OfflineCheckout#verifyLicenseAndMachine}, the
 * recommended entry point, which derives these options from the license's.
 *
 * <p>Immutable; the fingerprint comparison itself is not an option, it always runs.
 */
public final class MachineVerifyOptions {

  private static final MachineVerifyOptions DEFAULTS = builder().build();

  private final boolean requireEncrypted;
  private final boolean requireExpiry;
  private final String expectedLicenseId;
  private final Set<String> expectedPolicyIds;
  private final LongSupplier clock;

  private MachineVerifyOptions(Builder builder) {
    this.requireEncrypted = builder.requireEncrypted;
    this.requireExpiry = builder.requireExpiry;
    this.expectedLicenseId = builder.expectedLicenseId;
    this.expectedPolicyIds = builder.expectedPolicyIds == null ? null
        : Collections.unmodifiableSet(new LinkedHashSet<>(builder.expectedPolicyIds));
    this.clock = builder.clock;
  }

  /**
   * Returns options that require nothing beyond the fingerprint comparison.
   */
  public static MachineVerifyOptions defaults() {
    return DEFAULTS;
  }

  /**
   * Starts a builder with the defaults.
   */
  public static Builder builder() {
    return new Builder();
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
   * Returns the license id the file must name, or {@code null}.
   */
  public String expectedLicenseId() {
    return expectedLicenseId;
  }

  /** The accepted policy ids, or {@code null} when any policy is accepted. */
  public Set<String> expectedPolicyIds() {
    return expectedPolicyIds;
  }

  long now() {
    long now = clock == null ? System.currentTimeMillis() / 1000L : clock.getAsLong();
    // Fail closed: a negative clock would make every expiry check pass.
    if (now < 0) {
      throw new IllegalStateException("The verification clock returned a negative time: " + now
          + ".");
    }
    return now;
  }

  /** Builds {@link MachineVerifyOptions}. */
  public static final class Builder {
    private boolean requireEncrypted;
    private boolean requireExpiry;
    private String expectedLicenseId;
    private Set<String> expectedPolicyIds;
    private LongSupplier clock;

    private Builder() {
    }

    /** Rejects a plain file with {@code ENCRYPTION_REQUIRED}. Default {@code false}. */
    public Builder requireEncrypted(boolean value) {
      this.requireEncrypted = value;
      return this;
    }

    /** Rejects a file with no signed {@code exp} with {@code EXPIRY_REQUIRED}. Default false. */
    public Builder requireExpiry(boolean value) {
      this.requireExpiry = value;
      return this;
    }

    /**
     * Requires the signed {@code license_id} to equal this; otherwise {@code LICENSE_MISMATCH}.
     * Every verified machine file must carry {@code license_id} and {@code policy_id} (a file
     * without them is a payload error whatever the options say), so this compares, it never
     * decides whether the id is present.
     */
    public Builder expectedLicenseId(String value) {
      this.expectedLicenseId = value;
      return this;
    }

    /**
     * Requires the signed {@code policy_id} to be one of these; otherwise {@code
     * POLICY_MISMATCH}. A file that does not carry the field fails the check.
     */
    public Builder expectedPolicyIds(Collection<String> values) {
      this.expectedPolicyIds = values == null ? null : new LinkedHashSet<>(values);
      return this;
    }

    /** Uses this clock (unix seconds) for every time check. Default: the system clock. */
    public Builder clock(LongSupplier unixSeconds) {
      this.clock = Objects.requireNonNull(unixSeconds, "clock");
      return this;
    }

    /** Fixes the time used for every check. */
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
    public MachineVerifyOptions build() {
      return new MachineVerifyOptions(this);
    }
  }
}
