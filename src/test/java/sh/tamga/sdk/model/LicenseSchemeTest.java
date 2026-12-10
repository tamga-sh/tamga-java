package sh.tamga.sdk.model;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class LicenseSchemeTest {

  @Test
  void fromWireValueMapsTheOneSupportedSchemeToItsCase() {
    assertThat(LicenseScheme.fromWireValue("ML_DSA_87_SIGN"))
        .isEqualTo(LicenseScheme.ML_DSA_87_SIGN);
  }

  /** The server reads a NULL scheme as ML-DSA-87, so the SDK must too. */
  @Test
  void fromWireValueMapsNullAndEmptyStringToTheDefaultMlDsaScheme() {
    assertThat(LicenseScheme.fromWireValue(null)).isEqualTo(LicenseScheme.ML_DSA_87_SIGN);
    assertThat(LicenseScheme.fromWireValue("")).isEqualTo(LicenseScheme.ML_DSA_87_SIGN);
  }

  /**
   * Reading must never throw, and an unrecognised or removed scheme must never be mistaken for the
   * default or for "unsigned": it maps to {@code UNKNOWN}, which no verifier accepts.
   */
  @Test
  void fromWireValueMapsEveryOtherStringToUnknownWithoutThrowing() {
    for (String wire : new String[] {"SOME_FUTURE_SCHEME", "ED25519_SIGN", "RSA_2048_PKCS1_SIGN",
        "RSA_2048_PKCS1_PSS_SIGN", "RSA_2048_JWT_RS256", "ECDSA_P256_SIGN", "NONE",
        "ECDSA_P384_SIGN", "ml_dsa_87_sign", "ML_DSA_65_SIGN", " ML_DSA_87_SIGN"}) {
      assertThat(LicenseScheme.fromWireValue(wire)).as(wire).isEqualTo(LicenseScheme.UNKNOWN);
    }
  }

  @Test
  void unknownIsNotTheDefault() {
    assertThat(LicenseScheme.UNKNOWN).isNotEqualTo(LicenseScheme.ML_DSA_87_SIGN);
  }
}
