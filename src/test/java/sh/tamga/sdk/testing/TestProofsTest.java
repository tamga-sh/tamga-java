package sh.tamga.sdk.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.proof.OfflineProofV3;

class TestProofsTest {

  private static final String ACCOUNT = "01936f3e-0000-7000-8000-00000000a001";
  private static final Duration DAY = Duration.ofDays(1);

  private final TestSigningKey signer = TestSigningKey.generate();
  private final SigningKeySet keys = TestKeySets.active(signer);

  private static OfflineProofV3.Expected.Builder expected() {
    return OfflineProofV3.Expected.builder(ACCOUNT, TestPayloads.DEFAULT_MACHINE_ID,
        TestPayloads.DEFAULT_FINGERPRINT);
  }

  @Test
  void defaultProofVerifiesThroughThePublicVerifier() {
    String proof = TestProofs.proofV3(signer, new TestProofs.Claims());

    OfflineProofV3.Verified verified = OfflineProofV3.verify(proof, keys,
        expected().licenseId(TestPayloads.DEFAULT_LICENSE_ID)
            .productId(TestPayloads.DEFAULT_PRODUCT_ID).dataset(Collections.emptyMap()).build(),
        DAY);

    assertThat(proof).startsWith("v3.");
    assertThat(verified.keyId()).isEqualTo(signer.keyId());
    assertThat(verified.licenseExpiry()).isNull();
  }

  @Test
  void everyClaimIsOverridableAndBoundByTheVerifier() {
    Map<String, Object> dataset = new LinkedHashMap<>();
    dataset.put("nonce", "verifier-nonce-123");
    long issued = Instant.now().getEpochSecond() - 30;
    Instant expiry = Instant.parse("2030-05-06T07:08:09.123Z");
    String proof = TestProofs.proofV3(signer, new TestProofs.Claims().accountId("acc-1")
        .machineId("mach-1").fingerprint("fp-1").licenseId("lic-1").productId("prod-1")
        .policyId("pol-1").status("ACTIVE").licenseExpiry(expiry).issuedAt(issued)
        .kid("0123456789abcdef").dataset(dataset));

    OfflineProofV3.Verified verified = OfflineProofV3.verify(proof, keys,
        OfflineProofV3.Expected.builder("acc-1", "mach-1", "fp-1").licenseId("lic-1")
            .productId("prod-1").dataset(dataset).build(), DAY);

    assertThat(verified.issuedAt()).isEqualTo(issued);
    assertThat(verified.keyId()).isEqualTo("0123456789abcdef");
    assertThat(verified.licenseExpiry()).isEqualTo("2030-05-06T07:08:09.123Z");
    assertThat(verified.raw().path("license").path("policy_id").asText()).isEqualTo("pol-1");
  }

  @Test
  void theVerifierRefusesWhatTheClaimsContradict() {
    String suspended = TestProofs.proofV3(signer, new TestProofs.Claims().suspended(true));
    String old = TestProofs.proofV3(signer,
        new TestProofs.Claims().issuedAt(Instant.now().getEpochSecond() - 10 * 86_400L));
    String proof = TestProofs.proofV3(signer, new TestProofs.Claims());

    assertThatThrownBy(() -> OfflineProofV3.verify(suspended, keys, expected().build(), DAY))
        .isInstanceOf(TamgaCheckoutException.LicenseSuspendedException.class);
    assertThatThrownBy(() -> OfflineProofV3.verify(old, keys, expected().build(), DAY))
        .isInstanceOf(TamgaCheckoutException.ProofTooOldException.class);
    assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys,
        OfflineProofV3.Expected.builder(ACCOUNT, TestPayloads.DEFAULT_MACHINE_ID, "another-fp")
            .build(), DAY)).isInstanceOf(TamgaCheckoutException.FingerprintMismatchException.class);
  }

  @Test
  void rawPayloadIsSignedAsGiven() {
    String payload = "{\"v\":4,\"iat\":" + Instant.now().getEpochSecond() + "}";

    String proof = TestProofs.proofV3(signer, payload.getBytes(StandardCharsets.UTF_8));

    assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys, expected().build(), DAY))
        .isInstanceOf(TamgaCheckoutException.UnsupportedAlgorithmException.class);
  }

  @Test
  void proofSignedUnderAnotherContextIsRefused() {
    byte[] payload = new TestProofs.Claims().toJson(signer.keyId());

    for (MlDsa87.Context wrong : new MlDsa87.Context[] {MlDsa87.Context.LICENSE_FILE,
        MlDsa87.Context.MACHINE_FILE, MlDsa87.Context.VALIDATION_RESPONSE}) {
      String proof = TestProofs.sign(signer, wrong.bytes(), payload);

      assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys, expected().build(), DAY))
          .describedAs("proof signed under %s", wrong)
          .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
    }
    String empty = TestProofs.sign(signer, new byte[0], payload);
    assertThatThrownBy(() -> OfflineProofV3.verify(empty, keys, expected().build(), DAY))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void tamperedProofAndAnotherKeyAreRefused() {
    String proof = TestProofs.proofV3(signer, new TestProofs.Claims());
    String[] parts = proof.split("\\.");
    char first = parts[1].charAt(10);
    String tampered = parts[0] + "." + parts[1].substring(0, 10) + (first == 'A' ? 'B' : 'A')
        + parts[1].substring(11) + "." + parts[2];
    String other = TestProofs.proofV3(TestSigningKey.generate(), new TestProofs.Claims());

    assertThatThrownBy(() -> OfflineProofV3.verify(tampered, keys, expected().build(), DAY))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
    assertThatThrownBy(() -> OfflineProofV3.verify(other, keys, expected().build(), DAY))
        .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }
}
