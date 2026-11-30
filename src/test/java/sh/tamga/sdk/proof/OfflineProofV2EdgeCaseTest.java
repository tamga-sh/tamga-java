package sh.tamga.sdk.proof;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.support.OfflineFiles;

/** Proofs signed by a key the test owns, so the payload checks past the signature are reachable. */
class OfflineProofV2EdgeCaseTest {

  private static final long NOW = 1_800_000_000L;

  private final Ed25519PrivateKeyParameters signer =
      new Ed25519PrivateKeyParameters(new SecureRandom());
  private final SigningKeySet keys = OfflineFiles.keySetOf(signer);
  private final OfflineProofV2.Expected expected =
      OfflineProofV2.Expected.builder("acct", "mach", "fp").build();

  private String proof(String payloadJson) {
    String segment = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
    Ed25519Signer ed = new Ed25519Signer();
    ed.init(true, signer);
    byte[] message = segment.getBytes(StandardCharsets.US_ASCII);
    ed.update(message, 0, message.length);
    return "v2." + segment + "."
        + Base64.getUrlEncoder().withoutPadding().encodeToString(ed.generateSignature());
  }

  private static String payload(String version, String iat, String extra) {
    return "{\"v\":" + version + ",\"iat\":" + iat + ",\"account\":{\"id\":\"acct\"},"
        + "\"machine\":{\"id\":\"mach\",\"fingerprint\":\"fp\"},\"license\":{"
        + "\"id\":\"lic\",\"product_id\":\"prod\",\"suspended\":false}" + extra + "}";
  }

  @Test
  void wellFormedSignedProofVerifiesAndExposesItsPayload() {
    OfflineProofV2.Verified verified = OfflineProofV2.verify(
        proof(payload("2", String.valueOf(NOW), ",\"kid\":\"abc\"")), keys, expected,
        Duration.ofHours(1), NOW);

    assertThat(verified.issuedAt()).isEqualTo(NOW);
    assertThat(verified.keyId()).isEqualTo("abc");
    assertThat(verified.licenseExpiry()).isNull();
    assertThat(verified.raw().path("machine").path("id").asText()).isEqualTo("mach");
  }

  @Test
  void signedProofOfAnotherVersionIsUnsupported() {
    assertThatThrownBy(() -> OfflineProofV2.verify(proof(payload("3", String.valueOf(NOW), "")),
        keys, expected, Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.UnsupportedAlgorithmException.class);
  }

  @Test
  void signedProofWithoutAnIssueTimeIsMalformed() {
    assertThatThrownBy(() -> OfflineProofV2.verify(
        proof("{\"v\":2,\"account\":{\"id\":\"acct\"},\"machine\":{\"id\":\"mach\","
            + "\"fingerprint\":\"fp\"}}"), keys, expected, Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void signedPayloadThatIsNotAnObjectIsMalformed() {
    assertThatThrownBy(() -> OfflineProofV2.verify(proof("[1,2]"), keys, expected,
        Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    assertThatThrownBy(() -> OfflineProofV2.verify(proof("not json"), keys, expected,
        Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @Test
  void wrongLicenseIdIsLicenseMismatch() {
    OfflineProofV2.Expected other = OfflineProofV2.Expected.builder("acct", "mach", "fp")
        .licenseId("another").build();

    assertThatThrownBy(() -> OfflineProofV2.verify(proof(payload("2", String.valueOf(NOW), "")),
        keys, other, Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.LicenseMismatchException.class);
  }

  @Test
  void requiredDatasetThatTheProofLacksIsMismatch() {
    OfflineProofV2.Expected needsNonce = OfflineProofV2.Expected.builder("acct", "mach", "fp")
        .dataset(java.util.Collections.<String, Object>singletonMap("nonce", "n")).build();

    assertThatThrownBy(() -> OfflineProofV2.verify(proof(payload("2", String.valueOf(NOW), "")),
        keys, needsNonce, Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.ProofMismatchException.class)
        .satisfies(e -> assertThat(((TamgaCheckoutException) e).errorCode())
            .isEqualTo("PROOF_MISMATCH"));
  }

  @Test
  void theSystemClockOverloadAcceptsFreshProof() {
    long now = System.currentTimeMillis() / 1000L;

    assertThat(OfflineProofV2.verify(proof(payload("2", String.valueOf(now), "")), keys, expected,
        Duration.ofHours(1)).issuedAt()).isEqualTo(now);
  }

  @Test
  void licenseExpiryIsExposedWhenSigned() {
    String withExpiry = "{\"v\":2,\"iat\":" + NOW + ",\"account\":{\"id\":\"acct\"},"
        + "\"machine\":{\"id\":\"mach\",\"fingerprint\":\"fp\"},"
        + "\"license\":{\"expiry\":\"2027-01-01T00:00:00Z\",\"suspended\":false}}";

    OfflineProofV2.Verified verified = OfflineProofV2.verify(proof(withExpiry), keys, expected,
        Duration.ofHours(1), NOW);

    assertThat(verified.licenseExpiry()).isEqualTo("2027-01-01T00:00:00Z");
  }

  @Test
  void numericIssueTimeOrAccountIdIsNotAcceptable() {
    String numericIat = payload("2", "\"soon\"", "");
    String numericAccount = "{\"v\":2,\"iat\":" + NOW + ",\"account\":{\"id\":5},"
        + "\"machine\":{\"id\":\"mach\",\"fingerprint\":\"fp\"}}";

    assertThatThrownBy(() -> OfflineProofV2.verify(proof(numericIat), keys, expected,
        Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    assertThatThrownBy(() -> OfflineProofV2.verify(proof(numericAccount), keys, expected,
        Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.ProofMismatchException.class);
  }

  @Test
  void wrongPrefixSegmentOrSignatureLengthIsRefused() {
    String good = proof(payload("2", String.valueOf(NOW), ""));
    String[] parts = good.split("\\.");
    String shortSignature = parts[0] + "." + parts[1] + "."
        + Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[63]);

    assertThatThrownBy(() -> OfflineProofV2.verify("x2." + parts[1] + "." + parts[2], keys,
        expected, Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    assertThatThrownBy(() -> OfflineProofV2.verify("v2." + parts[1] + ".!!!", keys, expected,
        Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    assertThatThrownBy(() -> OfflineProofV2.verify(shortSignature, keys, expected,
        Duration.ofHours(1), NOW))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void expectedBuilderAcceptsNullDataset() {
    OfflineProofV2.Expected none = OfflineProofV2.Expected.builder("acct", "mach", "fp")
        .dataset(null).productId("prod").build();

    assertThat(OfflineProofV2.verify(proof(payload("2", String.valueOf(NOW), "")), keys, none,
        Duration.ofHours(1), NOW).issuedAt()).isEqualTo(NOW);
  }
}
