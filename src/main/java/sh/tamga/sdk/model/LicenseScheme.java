package sh.tamga.sdk.model;

/**
 * The signing scheme configured on a license or policy.
 *
 * <p>There is exactly one: every file, proof and response is signed with ML-DSA-87 (FIPS 204),
 * and the server answers {@code 422 SCHEME_NOT_SUPPORTED} to any other value. A missing scheme
 * means {@link #ML_DSA_87_SIGN}, so it does not read as an unsigned legacy key.
 *
 * <p>A wire value this SDK does not know -- a removed scheme name or one a future server adds --
 * maps to {@link #UNKNOWN} and never to a scheme that verifies anything, so reading a policy or
 * license cannot throw and cannot silently weaken what is accepted.
 */
public enum LicenseScheme {
  /** Wire value {@code ML_DSA_87_SIGN}, also what an absent or empty value means. */
  ML_DSA_87_SIGN("ML_DSA_87_SIGN"),
  /**
   * A scheme this SDK does not recognise, including every scheme the server removed ({@code
   * ED25519_SIGN}, {@code ECDSA_P256_SIGN}, {@code ECDSA_P384_SIGN}, the {@code RSA_2048_*}
   * family). Nothing is verified under it.
   */
  UNKNOWN("");

  private final String wireValue;

  LicenseScheme(String wireValue) {
    this.wireValue = wireValue;
  }

  /**
   * Maps a wire value to a scheme: {@code null} or empty is {@link #ML_DSA_87_SIGN} (the server
   * default), the exact string {@code ML_DSA_87_SIGN} is itself, and anything else is {@link
   * #UNKNOWN}. Never throws.
   */
  public static LicenseScheme fromWireValue(String wireValue) {
    if (wireValue == null || wireValue.isEmpty()
        || ML_DSA_87_SIGN.wireValue.equals(wireValue)) {
      return ML_DSA_87_SIGN;
    }
    return UNKNOWN;
  }
}
