package sh.tamga.sdk.proof;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.support.Vectors;

/** The seven shared v2 offline-proof vectors, plus the argument and format rules around them. */
class OfflineProofV2Test {

  private static final JsonNode VECTORS = Vectors.load("offline-proof-v2.json");
  private static final long ISSUED = 1_764_460_800L;
  private static final Duration DAY = Duration.ofSeconds(86_400);

  private static SigningKeySet keys() {
    return SigningKeySet.ofPublicKeys(VECTORS.get("public_key_b64").asText());
  }

  private static OfflineProofV2.Expected.Builder expected() {
    JsonNode e = VECTORS.get("expected");
    return OfflineProofV2.Expected.builder(e.get("account_id").asText(),
        e.get("machine_id").asText(), e.get("fingerprint").asText());
  }

  private static Map<String, Object> dataset() {
    Map<String, Object> dataset = new LinkedHashMap<>();
    dataset.put("nonce", VECTORS.get("expected").get("dataset").get("nonce").asText());
    return dataset;
  }

  private static String proof(String caseName) {
    for (JsonNode c : VECTORS.get("cases")) {
      if (caseName.equals(c.get("name").asText())) {
        return c.get("proof").asText();
      }
    }
    throw new IllegalArgumentException(caseName);
  }

  static Stream<String> caseNames() {
    Stream.Builder<String> names = Stream.builder();
    VECTORS.get("cases").forEach(c -> names.add(c.get("name").asText()));
    return names.build();
  }

  @ParameterizedTest
  @MethodSource("caseNames")
  void everyCaseHasTheExpectedOutcome(String name) {
    String proof = proof(name);
    String productId = VECTORS.get("expected").get("product_id").asText();
    OfflineProofV2.Expected strict = expected()
        .licenseId(VECTORS.get("expected").get("license_id").asText())
        .productId(productId).dataset(dataset()).build();

    switch (name) {
      case "valid":
        assertThat(OfflineProofV2.verify(proof, keys(), strict, DAY, ISSUED + 3600).issuedAt())
            .isEqualTo(ISSUED);
        break;
      case "too_old":
        assertThatThrownBy(() -> OfflineProofV2.verify(proof, keys(), strict, DAY, ISSUED))
            .isInstanceOf(TamgaCheckoutException.ProofTooOldException.class)
            .satisfies(e -> assertThat(((TamgaCheckoutException) e).errorCode())
                .isEqualTo("PROOF_TOO_OLD"));
        break;
      case "issued_in_future":
        assertThatThrownBy(() -> OfflineProofV2.verify(proof, keys(), strict, DAY, ISSUED))
            .isInstanceOf(TamgaCheckoutException.ProofNotYetValidException.class);
        break;
      case "other_product":
        assertThatThrownBy(() -> OfflineProofV2.verify(proof, keys(), strict, DAY, ISSUED + 10))
            .isInstanceOf(TamgaCheckoutException.ProductMismatchException.class);
        break;
      case "suspended_licence":
        assertThatThrownBy(() -> OfflineProofV2.verify(proof, keys(), strict, DAY, ISSUED + 10))
            .isInstanceOf(TamgaCheckoutException.LicenseSuspendedException.class);
        break;
      case "signed_by_unknown_key":
      case "payload_swapped_signature_kept":
        assertThatThrownBy(() -> OfflineProofV2.verify(proof, keys(), strict, DAY, ISSUED + 10))
            .isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
        break;
      default:
        throw new AssertionError("vector case without a test: " + name);
    }
  }

  @Test
  void theVectorFileHasSevenCases() {
    assertThat(VECTORS.get("cases")).hasSize(7);
  }

  @Test
  void wrongAccountMachineOrFingerprintIsRefusedWhateverElseIsRight() {
    String proof = proof("valid");
    long now = ISSUED + 10;

    assertThatThrownBy(() -> OfflineProofV2.verify(proof, keys(),
        OfflineProofV2.Expected.builder("other-account", "m", "f").build(), DAY, now))
        .isInstanceOf(TamgaCheckoutException.ProofMismatchException.class);
    assertThatThrownBy(() -> OfflineProofV2.verify(proof, keys(),
        OfflineProofV2.Expected.builder(
            VECTORS.get("expected").get("account_id").asText(), "other-machine", "f").build(),
        DAY, now)).isInstanceOf(TamgaCheckoutException.ProofMismatchException.class);
    assertThatThrownBy(() -> OfflineProofV2.verify(proof, keys(),
        OfflineProofV2.Expected.builder(VECTORS.get("expected").get("account_id").asText(),
            VECTORS.get("expected").get("machine_id").asText(), "another-fingerprint").build(),
        DAY, now)).isInstanceOf(TamgaCheckoutException.FingerprintMismatchException.class);
  }

  @Test
  void differentVerifierNonceInTheDatasetIsRefused() {
    Map<String, Object> other = Collections.singletonMap("nonce", "someone-elses-nonce");

    assertThatThrownBy(() -> OfflineProofV2.verify(proof("valid"), keys(),
        expected().dataset(other).build(), DAY, ISSUED + 10))
        .isInstanceOf(TamgaCheckoutException.ProofMismatchException.class);
  }

  @Test
  void unlimitedAcceptsAnyAgeButMustBeChosenExplicitly() {
    assertThat(OfflineProofV2.verify(proof("too_old"), keys(), expected().build(),
        OfflineProofV2.UNLIMITED, ISSUED + 10_000_000L).issuedAt()).isEqualTo(1_764_288_000L);
    assertThatThrownBy(() -> OfflineProofV2.verify(proof("valid"), keys(), expected().build(),
        null, ISSUED)).isInstanceOf(NullPointerException.class);
  }

  @Test
  void malformedProofsAreFormatErrorsNotNullPointers() {
    for (String bad : new String[] {null, "", "v1x0.abc", "v2.", "v2.a.b", "v2.a.b.c",
        "v2.!!!.@@@"}) {
      assertThatThrownBy(() -> OfflineProofV2.verify(bad, keys(), expected().build(), DAY, ISSUED))
          .isInstanceOf(TamgaCheckoutException.class);
    }
  }

  @Test
  void theV1ParserRejectsNullWithCheckoutErrorToo() {
    assertThatThrownBy(() -> OfflineProof.parse(null))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }
}
