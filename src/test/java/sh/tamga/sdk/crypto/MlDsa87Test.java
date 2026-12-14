package sh.tamga.sdk.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.support.MlDsaKey;
import sh.tamga.sdk.support.MlDsaVectors;

class MlDsa87Test {

  private static final byte[] MESSAGE = "tamga-ml-dsa-87".getBytes(StandardCharsets.UTF_8);
  private static final MlDsa87.Context CONTEXT = MlDsa87.Context.LICENSE_FILE;

  @Test
  void verifyReturnsTrueForValidSignature() {
    MlDsaKey key = MlDsaKey.generate();

    assertThat(MlDsa87.verify(key.publicKey(), MESSAGE, key.sign(MESSAGE, CONTEXT), CONTEXT))
        .isTrue();
  }

  @Test
  void publicKeyAndSignatureHaveTheDocumentedFixedLengths() {
    MlDsaKey key = MlDsaKey.generate();

    assertThat(key.publicKey()).hasSize(MlDsa87.PUBLIC_KEY_LENGTH).hasSize(2614);
    assertThat(key.sign(MESSAGE, CONTEXT)).hasSize(MlDsa87.SIGNATURE_LENGTH).hasSize(4627);
    assertThat(MlDsa87.RAW_PUBLIC_KEY_LENGTH).isEqualTo(2592);
  }

  @Test
  void eachContextIsTheExactAsciiStringWithNoTerminator() {
    assertThat(MlDsa87.Context.LICENSE_FILE.bytes())
        .isEqualTo("tamga/license-file/v1".getBytes(StandardCharsets.US_ASCII));
    assertThat(MlDsa87.Context.MACHINE_FILE.value()).isEqualTo("tamga/machine-file/v1");
    assertThat(MlDsa87.Context.OFFLINE_PROOF.value()).isEqualTo("tamga/offline-proof/v3");
    assertThat(MlDsa87.Context.VALIDATION_RESPONSE.value())
        .isEqualTo("tamga/validation-response/v1");
    assertThat(MlDsa87.Context.OFFLINE_BUNDLE.value()).isEqualTo("tamga/offline-bundle/v1");
  }

  @Test
  void contextBytesAreCopiesTheCallerCannotCorrupt() {
    byte[] bytes = MlDsa87.Context.MACHINE_FILE.bytes();
    bytes[0] = 'X';

    assertThat(MlDsa87.Context.MACHINE_FILE.bytes()[0]).isEqualTo((byte) 't');
  }

  @Test
  void signatureVerifiesOnlyUnderTheContextItWasMadeUnder() {
    MlDsaKey key = MlDsaKey.generate();
    for (MlDsa87.Context signedUnder : MlDsa87.Context.values()) {
      byte[] signature = key.sign(MESSAGE, signedUnder);
      for (MlDsa87.Context checkedUnder : MlDsa87.Context.values()) {
        assertThat(MlDsa87.verify(key.publicKey(), MESSAGE, signature, checkedUnder))
            .as(signedUnder + " checked as " + checkedUnder)
            .isEqualTo(signedUnder == checkedUnder);
      }
    }
  }

  @Test
  void signatureMadeWithTheEmptyContextNeverVerifies() {
    MlDsaKey key = MlDsaKey.generate();
    byte[] signature = key.signWithRawContext(MESSAGE, new byte[0]);

    for (MlDsa87.Context context : MlDsa87.Context.values()) {
      assertThat(MlDsa87.verify(key.publicKey(), MESSAGE, signature, context)).isFalse();
    }
  }

  /**
   * FIPS 204 binds the context as {@code 0x00 || len(ctx) || ctx || M} inside the algorithm. A
   * signer that instead prepended the context to the message with no context set does not produce
   * a signature this verifier accepts -- so the verifier is not emulating contexts by
   * concatenation either.
   */
  @Test
  void prependingTheContextToTheMessageIsNotTheSameAsSigningUnderIt() {
    MlDsaKey key = MlDsaKey.generate();
    byte[] context = CONTEXT.bytes();
    byte[] prepended = new byte[context.length + MESSAGE.length];
    System.arraycopy(context, 0, prepended, 0, context.length);
    System.arraycopy(MESSAGE, 0, prepended, context.length, MESSAGE.length);

    assertThat(MlDsa87.verify(key.publicKey(), MESSAGE,
        key.signWithRawContext(prepended, new byte[0]), CONTEXT)).isFalse();
  }

  @Test
  void verifyReturnsFalseForTamperedMessage() {
    MlDsaKey key = MlDsaKey.generate();
    byte[] signature = key.sign(MESSAGE, CONTEXT);
    byte[] tampered = MESSAGE.clone();
    tampered[0] ^= 0x01;

    assertThat(MlDsa87.verify(key.publicKey(), tampered, signature, CONTEXT)).isFalse();
  }

  @Test
  void verifyReturnsFalseForTamperedSignature() {
    MlDsaKey key = MlDsaKey.generate();
    byte[] signature = key.sign(MESSAGE, CONTEXT);
    signature[100] ^= 0x01;

    assertThat(MlDsa87.verify(key.publicKey(), MESSAGE, signature, CONTEXT)).isFalse();
  }

  @Test
  void verifyReturnsFalseForMismatchedKey() {
    MlDsaKey key = MlDsaKey.generate();
    MlDsaKey other = MlDsaKey.generate();

    assertThat(MlDsa87.verify(other.publicKey(), MESSAGE, key.sign(MESSAGE, CONTEXT), CONTEXT))
        .isFalse();
  }

  @Test
  void verifyReturnsFalseNotCrashForNullsAndGarbage() {
    MlDsaKey key = MlDsaKey.generate();
    byte[] signature = key.sign(MESSAGE, CONTEXT);

    assertThat(MlDsa87.verify(null, MESSAGE, signature, CONTEXT)).isFalse();
    assertThat(MlDsa87.verify(key.publicKey(), null, signature, CONTEXT)).isFalse();
    assertThat(MlDsa87.verify(key.publicKey(), MESSAGE, null, CONTEXT)).isFalse();
    assertThat(MlDsa87.verify(key.publicKey(), MESSAGE, signature, null)).isFalse();
    assertThat(MlDsa87.verify(new byte[2614], MESSAGE, signature, CONTEXT)).isFalse();
    assertThat(MlDsa87.verify(key.publicKey(), MESSAGE, new byte[4627], CONTEXT)).isFalse();
  }

  @Test
  void verifyRefusesSignaturesOneByteShortOrLong() {
    MlDsaKey key = MlDsaKey.generate();
    byte[] signature = key.sign(MESSAGE, CONTEXT);

    assertThat(MlDsa87.verify(key.publicKey(), MESSAGE, Arrays.copyOf(signature, 4626), CONTEXT))
        .isFalse();
    assertThat(MlDsa87.verify(key.publicKey(), MESSAGE, Arrays.copyOf(signature, 4628), CONTEXT))
        .isFalse();
  }

  @Test
  void bareRawKeyOrAnSpkiWithAnotherPrefixIsNotAnAcceptedPublicKeyEncoding() {
    MlDsaKey key = MlDsaKey.generate();
    byte[] signature = key.sign(MESSAGE, CONTEXT);
    byte[] raw = Arrays.copyOfRange(key.publicKey(), 22, 2614);
    byte[] otherOid = key.publicKey();
    otherOid[20] ^= 0x01;
    byte[] trailing = Arrays.copyOf(key.publicKey(), 2615);

    for (byte[] candidate : new byte[][] {raw, otherOid, trailing}) {
      assertThat(MlDsa87.isValidPublicKey(candidate)).isFalse();
      assertThat(MlDsa87.verify(candidate, MESSAGE, signature, CONTEXT)).isFalse();
    }
  }

  @Test
  void isValidPublicKeyAcceptsGeneratedAndVectorKeysAndRefusesNull() {
    assertThat(MlDsa87.isValidPublicKey(MlDsaKey.generate().publicKey())).isTrue();
    assertThat(MlDsa87.isValidPublicKey(MlDsaVectors.publicKey())).isTrue();
    assertThat(MlDsa87.isValidPublicKey(
        Base64.getDecoder().decode(MlDsaVectors.otherPublicKeyBase64()))).isTrue();
    assertThat(MlDsa87.isValidPublicKey(null)).isFalse();
  }

  @Test
  void theServersKidForTheSharedKeyIsReproduced() {
    assertThat(MlDsaVectors.publicKey()).hasSize(2614);
    assertThat(MlDsa87.keyId(MlDsaVectors.publicKey())).isEqualTo(MlDsaVectors.keyId());
  }

  @Test
  void keyIdIsTheFirstEightBytesOfSha384OverTheSpkiDerAsLowercaseHex() throws Exception {
    byte[] spki = MlDsaKey.generate().publicKey();
    byte[] digest = MessageDigest.getInstance("SHA-384").digest(spki);
    StringBuilder expected = new StringBuilder();
    for (int i = 0; i < 8; i++) {
      expected.append(String.format("%02x", digest[i]));
    }

    assertThat(MlDsa87.keyId(spki)).isEqualTo(expected.toString()).matches("[0-9a-f]{16}");
  }
}
