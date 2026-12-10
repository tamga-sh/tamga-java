package sh.tamga.sdk.proof;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.support.MlDsaKey;
import sh.tamga.sdk.support.OfflineFiles;

/** Proofs signed by a key the test owns, so the payload checks past the signature are reachable. */
class OfflineProofV3EdgeCaseTest {

  private static final long NOW = 1_800_000_000L;

  private final MlDsaKey signer = MlDsaKey.generate();
  private final SigningKeySet keys = OfflineFiles.keySetOf(signer);
  private final OfflineProofV3.Expected expected =
      OfflineProofV3.Expected.builder("acct", "mach", "fp").build();

  private String proof(String payloadJson) {
    String segment = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
    byte[] signature = signer.sign(segment.getBytes(StandardCharsets.US_ASCII),
        MlDsa87.Context.OFFLINE_PROOF);
    return "v3." + segment + "."
        + Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
  }

  private static String payload(String version, String iat, String extra) {
    return "{\"v\":" + version + ",\"iat\":" + iat + ",\"account\":{\"id\":\"acct\"},"
        + "\"machine\":{\"id\":\"mach\",\"fingerprint\":\"fp\"},\"license\":{"
        + "\"id\":\"lic\",\"product_id\":\"prod\",\"suspended\":false}" + extra + "}";
  }

  @Test
  void wellFormedSignedProofVerifiesAndExposesItsPayload() {
    OfflineProofV3.Verified verified = OfflineProofV3.verify(
        proof(payload("3", String.valueOf(NOW), ",\"kid\":\"abc\"")), keys, expected,
        Duration.ofHours(1), NOW);

    assertThat(verified.issuedAt()).isEqualTo(NOW);
    assertThat(verified.keyId()).isEqualTo("abc");
    assertThat(verified.licenseExpiry()).isNull();
    assertThat(verified.raw().path("machine").path("id").asText()).isEqualTo("mach");
  }

  @Test
  void signedProofOfAnotherVersionIsUnsupported() {
    assertThatThrownBy(() -> OfflineProofV3.verify(proof(payload("2", String.valueOf(NOW), "")),
        keys, expected, Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.UnsupportedAlgorithmException.class);
  }

  @Test
  void signedProofWithoutAnIssueTimeIsMalformed() {
    assertThatThrownBy(() -> OfflineProofV3.verify(
        proof("{\"v\":3,\"account\":{\"id\":\"acct\"},\"machine\":{\"id\":\"mach\","
            + "\"fingerprint\":\"fp\"}}"), keys, expected, Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void signedPayloadThatIsNotAnObjectIsMalformed() {
    assertThatThrownBy(() -> OfflineProofV3.verify(proof("[1,2]"), keys, expected,
        Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    assertThatThrownBy(() -> OfflineProofV3.verify(proof("not json"), keys, expected,
        Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void wrongLicenseIdIsLicenseMismatch() {
    OfflineProofV3.Expected other = OfflineProofV3.Expected.builder("acct", "mach", "fp")
        .licenseId("another").build();

    assertThatThrownBy(() -> OfflineProofV3.verify(proof(payload("3", String.valueOf(NOW), "")),
        keys, other, Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.LicenseMismatchException.class);
  }

  @Test
  void requiredDatasetThatTheProofLacksIsMismatch() {
    OfflineProofV3.Expected needsNonce = OfflineProofV3.Expected.builder("acct", "mach", "fp")
        .dataset(java.util.Collections.<String, Object>singletonMap("nonce", "n")).build();

    assertThatThrownBy(() -> OfflineProofV3.verify(proof(payload("3", String.valueOf(NOW), "")),
        keys, needsNonce, Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.ProofMismatchException.class)
        .satisfies(e -> assertThat(((TamgaCheckoutException) e).errorCode())
            .isEqualTo("PROOF_MISMATCH"));
  }

  @Test
  void theSystemClockOverloadAcceptsFreshProof() {
    long now = System.currentTimeMillis() / 1000L;

    assertThat(OfflineProofV3.verify(proof(payload("3", String.valueOf(now), "")), keys, expected,
        Duration.ofHours(1)).issuedAt()).isEqualTo(now);
  }

  @Test
  void licenseExpiryIsExposedWhenSigned() {
    String withExpiry = "{\"v\":3,\"iat\":" + NOW + ",\"account\":{\"id\":\"acct\"},"
        + "\"machine\":{\"id\":\"mach\",\"fingerprint\":\"fp\"},"
        + "\"license\":{\"expiry\":\"2027-01-01T00:00:00Z\",\"suspended\":false}}";

    OfflineProofV3.Verified verified = OfflineProofV3.verify(proof(withExpiry), keys, expected,
        Duration.ofHours(1), NOW);

    assertThat(verified.licenseExpiry()).isEqualTo("2027-01-01T00:00:00Z");
  }

  @Test
  void numericIssueTimeOrAccountIdIsNotAcceptable() {
    String numericIat = payload("3", "\"soon\"", "");
    String numericAccount = "{\"v\":3,\"iat\":" + NOW + ",\"account\":{\"id\":5},"
        + "\"machine\":{\"id\":\"mach\",\"fingerprint\":\"fp\"}}";

    assertThatThrownBy(() -> OfflineProofV3.verify(proof(numericIat), keys, expected,
        Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    assertThatThrownBy(() -> OfflineProofV3.verify(proof(numericAccount), keys, expected,
        Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.ProofMismatchException.class);
  }

  @Test
  void wrongPrefixSegmentOrSignatureLengthIsRefused() {
    String good = proof(payload("3", String.valueOf(NOW), ""));
    String[] parts = good.split("\\.");
    String shortSignature = parts[0] + "." + parts[1] + "."
        + Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[95]);

    assertThatThrownBy(() -> OfflineProofV3.verify("x3." + parts[1] + "." + parts[2], keys,
        expected, Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    assertThatThrownBy(() -> OfflineProofV3.verify("v3." + parts[1] + ".!!!", keys, expected,
        Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    assertThatThrownBy(() -> OfflineProofV3.verify(shortSignature, keys, expected,
        Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void expectedBuilderAcceptsNullDataset() {
    OfflineProofV3.Expected none = OfflineProofV3.Expected.builder("acct", "mach", "fp")
        .dataset(null).productId("prod").build();

    assertThat(OfflineProofV3.verify(proof(payload("3", String.valueOf(NOW), "")), keys, none,
        Duration.ofHours(1), NOW).issuedAt()).isEqualTo(NOW);
  }
}
