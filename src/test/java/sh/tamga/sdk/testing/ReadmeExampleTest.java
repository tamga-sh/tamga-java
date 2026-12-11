package sh.tamga.sdk.testing;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.Collections;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.LicenseFile;
import sh.tamga.sdk.checkout.LicenseVerifyOptions;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.checkout.VerifiedLicenseFile;

/** The README's "Testing your integration" example, kept compiling and passing. */
class ReadmeExampleTest {

  @Test
  void acceptsAnEncryptedLicenseWithTheRightEntitlement() {
    TestSigningKey key = TestSigningKey.generate();
    String pem = TestFiles.encryptedLicenseFile(key, TestPayloads.license()
        .key("MY-TEST-KEY")
        .entitlements("PRO")
        .expiry(Instant.parse("2099-01-01T00:00:00Z")));

    SigningKeySet trusted = SigningKeySet.ofPublicKeys(key.publicKeyBase64());

    VerifiedLicenseFile verified = LicenseFile.parse(pem).verifyWithClaims(
        trusted, "MY-TEST-KEY",
        LicenseVerifyOptions.builder()
            .requiredEntitlements(Collections.singletonList("PRO")).build());

    assertThat(verified.license().entitlements()).contains("PRO");
  }
}
