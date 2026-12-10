package sh.tamga.sdk.proof;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Collections;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.SigningKey;
import sh.tamga.sdk.support.MlDsaKey;

/**
 * Proofs signed by a trusted key whose payload is still not acceptable: duplicate keys, trailing
 * data, non-numeric or out-of-range numbers. Each is the SDK's own format error, never a runtime
 * exception escaping from the parser, and never a silently accepted value.
 */
class OfflineProofV3StrictnessTest {

  private static final MlDsaKey SIGNER = MlDsaKey.generate();
  private static final long ISSUED = 1_764_460_800L;
  private static final Duration DAY = Duration.ofSeconds(86_400);
  private static final String ACCOUNT = "01936f3e-0000-7000-8000-00000000a001";
  private static final String MACHINE = "01936f3e-0000-7000-8000-00000000e001";
  private static final String FINGERPRINT =
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
  private static final String BODY = "\"account\":{\"id\":\"" + ACCOUNT + "\"},"
      + "\"license\":{\"id\":\"lic\",\"product_id\":\"prod\",\"suspended\":false},"
      + "\"machine\":{\"id\":\"" + MACHINE + "\",\"fingerprint\":\"" + FINGERPRINT + "\"}";

  private static final String NOT_THE_FORM =
      "The offline proof is not of the form v3.<payload>.<signature>.";

  private static SigningKeySet keys() {
    return SigningKeySet.ofPublicKeys(SIGNER.publicKeyBase64());
  }

  private static OfflineProofV3.Expected expected() {
    return OfflineProofV3.Expected.builder(ACCOUNT, MACHINE, FINGERPRINT).build();
  }

  /** A proof over {@code payloadJson}, genuinely signed by the trusted key. */
  private static String signedProof(String payloadJson) {
    String segment = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
    byte[] signature = SIGNER.sign(segment.getBytes(StandardCharsets.US_ASCII),
        MlDsa87.Context.OFFLINE_PROOF);
    return "v3." + segment + "." + Base64.getUrlEncoder().withoutPadding()
        .encodeToString(signature);
  }

  private static String payload(String iat) {
    return "{\"v\":3,\"iat\":" + iat + "," + BODY + "}";
  }

  private static void assertFormatError(String proof, String message) {
    assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(), expected(), DAY, ISSUED + 10))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessage(message);
  }

  @Test
  void theControlProofVerifies() {
    assertThat(OfflineProofV3.verify(signedProof(payload(String.valueOf(ISSUED))), keys(),
        expected(), DAY, ISSUED + 10)).isNotNull();
  }

  @Test
  void proofStillVerifiesUnderRetiredKeyUnlikeSignedResponse() throws Exception {
    SigningKey retired = SigningKey.fromResourceNode(new ObjectMapper().readTree(
        "{\"type\":\"signing-keys\",\"id\":\"" + SIGNER.keyId() + "\",\"attributes\":{"
            + "\"algorithm\":\"ml_dsa_87\",\"publicKey\":\"" + SIGNER.publicKeyBase64()
            + "\",\"status\":\"retired\"}}"));
    SigningKeySet set = SigningKeySet.of(Collections.singletonList(retired));

    assertThat(retired.isRetired()).isTrue();
    assertThat(set.contains(SIGNER.keyId())).isTrue();
    assertThat(OfflineProofV3.verify(signedProof(payload(String.valueOf(ISSUED))), set,
        expected(), DAY, ISSUED + 10)).isNotNull();
  }

  @Test
  void duplicateKeyInSignedPayloadIsFormatError() {
    // A second "iat" must not quietly win over the first.
    assertFormatError(signedProof("{\"v\":3,\"iat\":" + ISSUED + ",\"iat\":" + (ISSUED + 5)
        + "," + BODY + "}"), "The offline proof payload is not valid JSON.");
    assertFormatError(signedProof("{\"v\":3,\"iat\":" + ISSUED + "," + BODY
        + ",\"machine\":{\"id\":\"other\"}}"), "The offline proof payload is not valid JSON.");
  }

  @Test
  void trailingDataAfterTheSignedPayloadIsFormatError() {
    assertFormatError(signedProof(payload(String.valueOf(ISSUED)) + "{}"),
        "The offline proof payload is not valid JSON.");
  }

  @Test
  void signedPayloadThatIsNotAnObjectIsFormatError() {
    assertFormatError(signedProof("[1,2,3]"), "The offline proof payload is not a JSON object.");
  }

  @ParameterizedTest
  @ValueSource(strings = {"NaN", "Infinity", "-Infinity", "1e400x"})
  void nonNumericIssueTimeIsFormatError(String iat) {
    assertFormatError(signedProof(payload(iat)), "The offline proof payload is not valid JSON.");
  }

  @ParameterizedTest
  @ValueSource(strings = {"-1", "1.5", "1e3", "99999999999999999999999", "\"1764460800\"",
      "null", "true"})
  void issueTimeThatIsNotNonNegativeLongIsFormatError(String iat) {
    assertFormatError(signedProof(payload(iat)), "The offline proof carries no issue time.");
  }

  @Test
  void issueTimeWithThousandsOfDigitsIsFormatErrorNotAnEscapingParserException() {
    String huge = String.join("", Collections.nCopies(5000, "9"));

    assertThatThrownBy(() -> OfflineProofV3.verify(signedProof(payload(huge)), keys(),
        expected(), DAY, ISSUED + 10))
        .isExactlyInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {"\n", "\r\n", " ", "\t"})
  void proofWithTrailingWhitespaceIsFormatError(String suffix) {
    // A segment check by find() or a pattern ending in "$" would let a trailing newline through.
    String proof = signedProof(payload(String.valueOf(ISSUED)));

    assertFormatError(proof + suffix, NOT_THE_FORM);
    assertFormatError(suffix + proof, NOT_THE_FORM);
  }

  @Test
  void negativeMaxAgeOrClockIsRefusedRatherThanPassingEveryProof() {
    String proof = signedProof(payload(String.valueOf(ISSUED)));

    assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(), expected(),
        Duration.ofSeconds(-1), ISSUED + 10))
        .isExactlyInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("maxAge must not be negative");
    assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(), expected(), DAY, -1L))
        .isExactlyInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("nowUnixSeconds");
  }

  @Test
  void onlyTheUnlimitedSentinelDisablesTheAgeCheck() {
    String proof = signedProof(payload(String.valueOf(ISSUED)));
    long muchLater = ISSUED + 10L * 365 * 86_400;

    assertThat(OfflineProofV3.verify(proof, keys(), expected(), OfflineProofV3.UNLIMITED,
        muchLater)).isNotNull();
    assertThatThrownBy(() -> OfflineProofV3.verify(proof, keys(), expected(),
        Duration.ofDays(365), muchLater))
        .isExactlyInstanceOf(TamgaCheckoutException.ProofTooOldException.class);
  }
}
