package sh.tamga.sdk.proof;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.support.MlDsaVectors;
import sh.tamga.sdk.support.Vectors;

/** The seven shared v3 offline-proof vectors, plus the argument and format rules around them. */
class OfflineProofV3Test {

  private static final JsonNode VECTORS = Vectors.load("offline-proof-v3.json");
  private static final long ISSUED = 1_764_460_800L;
  private static final Duration DAY = Duration.ofSeconds(86_400);

  private static SigningKeySet keys() {
    return SigningKeySet.ofPublicKeys(VECTORS.get("public_key_b64").asText());
  }

  private static OfflineProofV3.Expected.Builder expected() {
    JsonNode e = VECTORS.get("expected");
    return OfflineProofV3.Expected.builder(e.get("account_id").asText(),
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
    OfflineProofV3.Expected strict = expected()
        .licenseId(VECTORS.get("expected").get("license_id").asText())
        .productId(productId).dataset(dataset()).build();

    switch (name) {
      case "valid":
        assertThat(OfflineProofV3.verify(proof, keys(), strict, DAY, ISSUED + 3600).issuedAt())
            .isEqualTo(ISSUED);
        break;
      case "too_old":
        assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(), strict, DAY, ISSUED))
            .isInstanceOf(TamgaCheckoutException.ProofTooOldException.class)
            .satisfies(e -> assertThat(((TamgaCheckoutException) e).errorCode())
                .isEqualTo("PROOF_TOO_OLD"));
        break;
      case "issued_in_future":
        assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(), strict, DAY, ISSUED))
            .isInstanceOf(TamgaCheckoutException.ProofNotYetValidException.class);
        break;
      case "other_product":
        assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(), strict, DAY, ISSUED + 10))
            .isInstanceOf(TamgaCheckoutException.ProductMismatchException.class);
        break;
      case "suspended_licence":
        assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(), strict, DAY, ISSUED + 10))
            .isInstanceOf(TamgaCheckoutException.LicenseSuspendedException.class);
        break;
      case "signed_by_unknown_key":
      case "payload_swapped_signature_kept":
        assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(), strict, DAY, ISSUED + 10))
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

    assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(),
        OfflineProofV3.Expected.builder("other-account", "m", "f").build(), DAY, now))
        .isInstanceOf(TamgaCheckoutException.ProofMismatchException.class);
    assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(),
        OfflineProofV3.Expected.builder(
            VECTORS.get("expected").get("account_id").asText(), "other-machine", "f").build(),
        DAY, now)).isInstanceOf(TamgaCheckoutException.ProofMismatchException.class);
    assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(),
        OfflineProofV3.Expected.builder(VECTORS.get("expected").get("account_id").asText(),
            VECTORS.get("expected").get("machine_id").asText(), "another-fingerprint").build(),
        DAY, now)).isInstanceOf(TamgaCheckoutException.FingerprintMismatchException.class);
  }

  @Test
  void differentVerifierNonceInTheDatasetIsRefused() {
    Map<String, Object> other = Collections.singletonMap("nonce", "someone-elses-nonce");

    assertThatThrownBy(() -> OfflineProofV3.verify(proof("valid"), keys(),
        expected().dataset(other).build(), DAY, ISSUED + 10))
        .isInstanceOf(TamgaCheckoutException.ProofMismatchException.class);
  }

  @Test
  void unlimitedAcceptsAnyAgeButMustBeChosenExplicitly() {
    assertThat(OfflineProofV3.verify(proof("too_old"), keys(), expected().build(),
        OfflineProofV3.UNLIMITED, ISSUED + 10_000_000L).issuedAt()).isEqualTo(1_764_288_000L);
    assertThatThrownBy(() -> OfflineProofV3.verify(proof("valid"), keys(), expected().build(),
        null, ISSUED)).isInstanceOf(NullPointerException.class);
  }

  @Test
  void malformedProofsAreFormatErrorsNotNullPointers() {
    String valid = proof("valid");
    for (String bad : new String[] {null, "", "v1x0.abc", "v3.", "v3.a.b.c", "v3.!!!.@@@",
        "v3.a.b=", valid + "\n", valid + ".", "v3..x", "v3.x."}) {
      assertThatThrownBy(() -> OfflineProofV3.verify(bad, keys(), expected().build(), DAY, ISSUED))
          .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    }
  }

  /**
   * The removed proof forms are not recognised, and the version prefix is the only thing that
   * routes a proof: a v2 or v1x0 proof must never reach a verifier for another algorithm.
   */
  @Test
  void earlierProofVersionsAreRefusedAsMalformed() {
    String valid = proof("valid");
    String payloadSegment = valid.split("\\.")[1];
    String signatureSegment = valid.split("\\.")[2];

    for (String old : new String[] {"v2." + payloadSegment + "." + signatureSegment,
        "v1x0." + signatureSegment, "V3." + payloadSegment + "." + signatureSegment}) {
      assertThatThrownBy(() -> OfflineProofV3.verify(old, keys(), expected().build(), DAY,
          ISSUED + 10)).isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    }
  }

  @Test
  void signatureOfTheWrongLengthIsRefusedBeforeAnyKeyIsTried() {
    String valid = proof("valid");
    String[] parts = valid.split("\\.");
    byte[] signature = Base64.getUrlDecoder().decode(parts[2]);

    for (int length : new int[] {96, 4626, 4628}) {
      byte[] resized = Arrays.copyOf(signature, length);
      String proof = parts[0] + "." + parts[1] + "."
          + Base64.getUrlEncoder().withoutPadding().encodeToString(resized);
      assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(), expected().build(), DAY,
          ISSUED + 10)).isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
    }
  }

  /** The {@code ml_dsa_vectors.json} proof: the same contract, from the combined vector file. */
  @Test
  void theCombinedVectorFilesProofVerifies() {
    String proof = MlDsaVectors.root().get("offline_proof").get("proof").asText();

    assertThat(OfflineProofV3.verify(proof, keys(), expected().build(), DAY, ISSUED + 3600)
        .issuedAt()).isEqualTo(ISSUED);
  }

  /**
   * Signed by the vector key over the right bytes, but under the licence-file context or none:
   * the offline-proof verifier uses {@code tamga/offline-proof/v3} and refuses both.
   */
  static Stream<String> wrongContextProofs() {
    Stream.Builder<String> names = Stream.builder();
    MlDsaVectors.root().get("wrong_context").get("offline_proofs").fieldNames()
        .forEachRemaining(names::add);
    return names.build();
  }

  @Test
  void theWrongContextSetHasBothProofs() {
    assertThat(wrongContextProofs())
        .containsExactlyInAnyOrder("signed_as_licence_file", "signed_with_empty_context");
  }

  @ParameterizedTest
  @MethodSource("wrongContextProofs")
  void proofSignedUnderTheWrongContextIsRefused(String name) {
    String proof = MlDsaVectors.root().get("wrong_context").get("offline_proofs").get(name)
        .asText();

    assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(), expected().build(), DAY,
        ISSUED + 10)).isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void theVectorKeyIsTheSharedMlDsaKey() {
    assertThat(MlDsa87.keyId(Base64.getDecoder().decode(VECTORS.get("public_key_b64").asText())))
        .isEqualTo(VECTORS.get("kid").asText());
  }
}
