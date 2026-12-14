package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.model.TamgaJsonMapper;
import sh.tamga.sdk.testing.TestBundles;
import sh.tamga.sdk.testing.TestKeySets;
import sh.tamga.sdk.testing.TestSigningKey;

/** A33: the signature and the payload must be canonical base64, and only that is stored. */
class BundleReaderCanonicalBase64Test {

  private static final String ALPHABET =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  private final TestSigningKey signer = TestSigningKey.generate();

  private JsonNode envelopeOf(String bundle) throws IOException {
    String body = bundle.split("\n")[1];
    return TamgaJsonMapper.strictReader().readTree(Base64.getDecoder().decode(body));
  }

  /** Same decoded bytes, different text: the last data character gets a stray low bit. */
  private static String withDirtyPaddingBits(String base64) {
    int at = base64.indexOf('=');
    assertThat(at).isPositive();
    int index = ALPHABET.indexOf(base64.charAt(at - 1));
    String dirty = base64.substring(0, at - 1) + ALPHABET.charAt(index ^ 1) + base64.substring(at);
    assertThat(Base64.getDecoder().decode(dirty)).isEqualTo(Base64.getDecoder().decode(base64));
    return dirty;
  }

  private static void assertRefused(String bundle, TestSigningKey signer) {
    assertThatThrownBy(() -> BundleReader.open(bundle, TestKeySets.active(signer),
        BundleReader.KeyUse.IMPORT)).isInstanceOf(OfflineException.class)
        .satisfies(e -> {
          assertThat(((OfflineException) e).code())
              .isEqualTo(OfflineException.Code.BUNDLE_INVALID);
          assertThat(e).hasMessage(OfflineException.bundleInvalid().getMessage());
        });
  }

  @Test
  void signatureWithNonZeroPaddingBitsIsRefused() throws IOException {
    JsonNode envelope = envelopeOf(TestBundles.builder(signer).build());

    String bundle = TestBundles.envelope(envelope.get("enc").asText(),
        withDirtyPaddingBits(envelope.get("sig").asText()), "base64+ml-dsa-87");

    assertRefused(bundle, signer);
  }

  @Test
  void signatureWithoutItsPaddingIsRefused() throws IOException {
    JsonNode envelope = envelopeOf(TestBundles.builder(signer).build());
    String sig = envelope.get("sig").asText();

    String bundle = TestBundles.envelope(envelope.get("enc").asText(),
        sig.substring(0, sig.indexOf('=')), "base64+ml-dsa-87");

    assertRefused(bundle, signer);
  }

  @Test
  void payloadWithNonZeroPaddingBitsIsRefusedEvenWhenItsSignatureIsValid() throws IOException {
    JsonNode envelope = envelopeOf(TestBundles.builder(signer).build());
    byte[] json = Base64.getDecoder().decode(envelope.get("enc").asText());
    StringBuilder padded = new StringBuilder(new String(json, StandardCharsets.UTF_8));
    while (padded.length() % 3 != 1) {
      padded.append(' ');
    }
    String enc = Base64.getEncoder()
        .encodeToString(padded.toString().getBytes(StandardCharsets.UTF_8));
    String dirty = withDirtyPaddingBits(enc);
    String sig = Base64.getEncoder().encodeToString(
        signer.sign(dirty.getBytes(StandardCharsets.UTF_8), MlDsa87.Context.OFFLINE_BUNDLE));

    assertRefused(TestBundles.envelope(dirty, sig, "base64+ml-dsa-87"), signer);
    // The clean twin of the same payload is accepted, so the refusal is the padding alone.
    String cleanSig = Base64.getEncoder().encodeToString(
        signer.sign(enc.getBytes(StandardCharsets.UTF_8), MlDsa87.Context.OFFLINE_BUNDLE));
    assertThat(BundleReader.open(TestBundles.envelope(enc, cleanSig, "base64+ml-dsa-87"),
        TestKeySets.active(signer), BundleReader.KeyUse.IMPORT).info.jti()).isNotEmpty();
  }
}
