package sh.tamga.sdk.error;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The signing-key conditions, and what a caller can read off each. */
class SigningKeyExceptionTest {

  @Test
  void signatureFailureThroughSetNamesTheSetsOwnKeyIds() {
    TamgaCheckoutException.SignatureVerificationException error =
        new TamgaCheckoutException.SignatureVerificationException(
            Arrays.asList("1111111111111111", "2222222222222222"));

    assertThat(error.trustedKeyIds()).containsExactly("1111111111111111", "2222222222222222");
    assertThat(error.getMessage())
        .startsWith("Signature verification failed under every trusted key")
        .contains("(key ids: 1111111111111111, 2222222222222222)")
        .contains("key rotation");
  }

  @Test
  void signatureFailureDegradesGracefullyWhenNothingWasHeld() {
    TamgaCheckoutException.SignatureVerificationException nulls =
        new TamgaCheckoutException.SignatureVerificationException(null);
    TamgaCheckoutException.SignatureVerificationException empty =
        new TamgaCheckoutException.SignatureVerificationException(
            Collections.<String>emptyList());

    assertThat(nulls.trustedKeyIds()).isEmpty();
    assertThat(nulls.getMessage()).contains("(key ids: none)");
    assertThat(empty.getMessage()).contains("(key ids: none)");
  }

  @Test
  void singleKeySignatureFailureHasNoKeyIds() {
    TamgaCheckoutException.SignatureVerificationException error =
        new TamgaCheckoutException.SignatureVerificationException();

    assertThat(error.trustedKeyIds()).isEmpty();
    assertThat(error.getMessage())
        .isEqualTo("Signature verification failed -- the file may be forged or corrupted.");
  }

  @Test
  void theTrustedListCannotBeMutatedThroughTheException() {
    List<String> source = new ArrayList<>(
        Collections.singletonList("1111111111111111"));
    TamgaCheckoutException.SignatureVerificationException error =
        new TamgaCheckoutException.SignatureVerificationException(source);
    source.add("2222222222222222");

    assertThat(error.trustedKeyIds()).containsExactly("1111111111111111");
    assertThatThrownBy(() -> error.trustedKeyIds().add("x"))
        .isInstanceOf(UnsupportedOperationException.class);
  }

  @Test
  void trustedKeyIdsIsNeverNullAfterJavaSerialization() throws Exception {
    // The list is transient; a deserialized exception reports none rather than null.
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(new TamgaCheckoutException.SignatureVerificationException(
          Collections.singletonList("1111111111111111")));
    }
    Object copy;
    try (ObjectInputStream in =
        new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      copy = in.readObject();
    }

    assertThat(((TamgaCheckoutException.SignatureVerificationException) copy).trustedKeyIds())
        .isEmpty();
  }

  @Test
  void theRequiredInputErrorsCarryTheirCodes() {
    assertThat(new TamgaCheckoutException.LicenseKeyRequiredException().errorCode())
        .isEqualTo("LICENSE_KEY_REQUIRED");
    assertThat(new TamgaCheckoutException.FingerprintRequiredException().errorCode())
        .isEqualTo("FINGERPRINT_REQUIRED");
  }

  @Test
  void noUsableKeyNamesWhatWasPresentButUnusable() {
    TamgaCheckoutException.NoUsableSigningKeyException listed =
        new TamgaCheckoutException.NoUsableSigningKeyException(
            Arrays.asList("1111111111111111", "2222222222222222"));
    TamgaCheckoutException.NoUsableSigningKeyException emptySet =
        new TamgaCheckoutException.NoUsableSigningKeyException(Collections.<String>emptyList());
    TamgaCheckoutException.NoUsableSigningKeyException nullSet =
        new TamgaCheckoutException.NoUsableSigningKeyException(null);

    assertThat(listed.presentKeyIds())
        .containsExactly("1111111111111111", "2222222222222222");
    assertThat(listed.getMessage()).contains("present but unusable");
    assertThat(emptySet.getMessage()).contains("it is empty");
    assertThat(nullSet.presentKeyIds()).isEmpty();
    assertThat(nullSet.getMessage()).contains("it is empty");
    // Not a signature failure: no file could have verified against an empty set.
    assertThat(nullSet)
        .isNotInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }
}
