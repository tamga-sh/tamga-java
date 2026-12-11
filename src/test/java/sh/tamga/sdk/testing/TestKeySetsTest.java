package sh.tamga.sdk.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.LicenseFile;
import sh.tamga.sdk.checkout.LicenseVerifyOptions;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.proof.OfflineProofV3;

class TestKeySetsTest {

  private final TestSigningKey retired = TestSigningKey.generate();
  private final TestSigningKey current = TestSigningKey.generate();
  private final SigningKeySet rotated = TestKeySets.withRetired(current, retired);

  @Test
  void rotatedSetHoldsBothKeysAndSkipsNothing() {
    assertThat(rotated.keyIds()).containsExactly(current.keyId(), retired.keyId());
    assertThat(rotated.skippedKeyIds()).isEmpty();
    assertThat(rotated.mismatchedKeyIds()).isEmpty();
  }

  @Test
  void fileSignedBeforeTheRotationStillVerifiesAndNamesTheRetiredKey() {
    String pem = TestFiles.plainLicenseFile(retired, TestPayloads.license());

    assertThat(LicenseFile.parse(pem).verifyWithClaims(rotated, TestPayloads.DEFAULT_LICENSE_KEY,
        LicenseVerifyOptions.defaults()).key().isRetired()).isTrue();
  }

  @Test
  void fileSignedByTheCurrentKeyVerifiesAndNamesAnActiveKey() {
    String pem = TestFiles.plainLicenseFile(current, TestPayloads.license());

    assertThat(LicenseFile.parse(pem).verifyWithClaims(rotated, TestPayloads.DEFAULT_LICENSE_KEY,
        LicenseVerifyOptions.defaults()).key().isLive()).isTrue();
  }

  @Test
  void proofSignedByTheRetiredKeyStillVerifies() {
    String proof = TestProofs.proofV3(retired, new TestProofs.Claims());

    assertThat(OfflineProofV3.verify(proof, rotated,
        OfflineProofV3.Expected.builder("01936f3e-0000-7000-8000-00000000a001",
            TestPayloads.DEFAULT_MACHINE_ID, TestPayloads.DEFAULT_FINGERPRINT).build(),
        Duration.ofDays(1)).keyId()).isEqualTo(retired.keyId());
  }

  @Test
  void keyOutsideTheSetIsNotTrusted() {
    String pem = TestFiles.plainLicenseFile(TestSigningKey.generate(), TestPayloads.license());

    assertThatThrownBy(() -> LicenseFile.parse(pem).verifyWithClaims(rotated,
        TestPayloads.DEFAULT_LICENSE_KEY, LicenseVerifyOptions.defaults()))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void activeOnlySetHoldsEveryKeyGiven() {
    SigningKeySet set = TestKeySets.active(current, retired);

    assertThat(set.keyIds()).containsExactly(current.keyId(), retired.keyId());
    assertThat(TestKeySets.active().isEmpty()).isTrue();
  }

  @Test
  void rotatedSetWithNoRetiredKeysHoldsTheCurrentOne() {
    assertThat(TestKeySets.withRetired(current).keyIds()).containsExactly(current.keyId());
  }
}
