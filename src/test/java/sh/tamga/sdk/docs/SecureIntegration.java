package sh.tamga.sdk.docs;

// README-EXAMPLE-START
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import sh.tamga.sdk.AuthTransport;
import sh.tamga.sdk.TamgaClient;
import sh.tamga.sdk.checkout.LicenseVerifyOptions;
import sh.tamga.sdk.checkout.OfflineCheckout;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.checkout.VerifiedLicenseAndMachine;
import sh.tamga.sdk.proof.OfflineProofV3;

/** The README's secure-integration example, kept compiling. */
public final class SecureIntegration {

  private static final String ACCOUNT_ID = "YOUR-ACCOUNT-ID";
  private static final String PRODUCT_ID = "YOUR-PRODUCT-ID";

  // Your account's ML-DSA-87 public keys, as GET /signing-keys publishes them: standard base64 of
  // the 2614-byte SubjectPublicKeyInfo, about 3.5 KB each, so they ship as resources in your jar
  // (this repository's copies are the shared test keys -- replace them).
  private static final String CURRENT_KEY = bundledKey("/tamga-signing-keys/current.pub");
  private static final String PREVIOUS_KEY = bundledKey("/tamga-signing-keys/previous.pub");

  // 1. Public keys compiled into the build. Never fetched at runtime and never merged with
  //    fetched keys. Ship the next key in a release before the account rotates, and keep the
  //    retired ones in the set.
  private static final SigningKeySet TRUSTED_KEYS =
      SigningKeySet.ofPublicKeys(CURRENT_KEY, PREVIOUS_KEY);

  // 3 and 4. A client pinned to this product that refuses unsigned or forged verdicts.
  static TamgaClient client(String licenseKey) {
    return TamgaClient.builder(ACCOUNT_ID)
        .auth(AuthTransport.licenseKey(licenseKey))
        .productId(PRODUCT_ID)
        .responseSigning(TRUSTED_KEYS, true)
        .build();
  }

  // 2 and 5. One call for the pair, with the options that matter. Entitlements are gated on the
  //          signed list, never on the unsigned `included` section.
  static VerifiedLicenseAndMachine verifyOffline(String licensePem, String machinePem,
      String licenseKey, String fingerprint, long trustedUnixSeconds) {
    LicenseVerifyOptions options = LicenseVerifyOptions.builder()
        .expectedProductId(PRODUCT_ID)
        .requireEncrypted(true)
        .requireExpiry(true)
        .requiredEntitlements(Arrays.asList("EXPORT"))
        .nowUnixSeconds(trustedUnixSeconds)
        .build();
    return OfflineCheckout.verifyLicenseAndMachine(
        licensePem, machinePem, licenseKey, fingerprint, TRUSTED_KEYS, options);
  }

  // 6. A proof is only as fresh as the nonce you asked it to carry and the age you accept.
  static void verifyProof(String proof, String machineId, String fingerprint, String licenseId,
      String nonce, long trustedUnixSeconds) {
    Map<String, Object> challenge = Collections.<String, Object>singletonMap("nonce", nonce);
    OfflineProofV3.verify(proof, TRUSTED_KEYS,
        OfflineProofV3.Expected.builder(ACCOUNT_ID, machineId, fingerprint)
            .licenseId(licenseId)
            .productId(PRODUCT_ID)
            .dataset(challenge)
            .build(),
        Duration.ofHours(24), trustedUnixSeconds);
  }

  private static String bundledKey(String resource) {
    try (InputStream in = SecureIntegration.class.getResourceAsStream(resource)) {
      if (in == null) {
        throw new IllegalStateException("Missing bundled signing key " + resource);
      }
      return new String(in.readAllBytes(), StandardCharsets.US_ASCII).trim();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private SecureIntegration() {
  }
}
// README-EXAMPLE-END
