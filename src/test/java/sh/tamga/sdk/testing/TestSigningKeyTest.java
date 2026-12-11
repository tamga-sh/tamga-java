package sh.tamga.sdk.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.support.Vectors;

class TestSigningKeyTest {

  private static final byte[] MESSAGE = "a licence".getBytes(StandardCharsets.UTF_8);

  @Test
  void generatesAnSpkiKeyTheSdkRecognises() {
    TestSigningKey key = TestSigningKey.generate();

    assertThat(key.publicKey()).hasSize(MlDsa87.PUBLIC_KEY_LENGTH);
    assertThat(MlDsa87.isValidPublicKey(key.publicKey())).isTrue();
    assertThat(Base64.getDecoder().decode(key.publicKeyBase64())).isEqualTo(key.publicKey());
    assertThat(key.keyId()).isEqualTo(MlDsa87.keyId(key.publicKey())).hasSize(16);
  }

  @Test
  void twoGeneratedKeysDiffer() {
    assertThat(TestSigningKey.generate().publicKey())
        .isNotEqualTo(TestSigningKey.generate().publicKey());
  }

  @Test
  void seedGivesTheSameKeyEveryTime() {
    byte[] seed = new byte[TestSigningKey.SEED_LENGTH];
    Arrays.fill(seed, (byte) 7);

    assertThat(TestSigningKey.fromSeed(seed).publicKey())
        .isEqualTo(TestSigningKey.fromSeed(seed).publicKey());
  }

  @Test
  void seedDerivesTheSamePublicKeyAsTheServerVectorsKey() {
    // The vector's private key is PKCS#8 seed form: a 22-byte prefix, then the 32-byte seed. An
    // independent implementation produced the vector's public key from it.
    JsonNode vector = Vectors.load("offline-proof-v3.json");
    byte[] pkcs8 = Base64.getDecoder().decode(vector.get("private_key_pkcs8_b64").asText());
    byte[] seed = Arrays.copyOfRange(pkcs8, pkcs8.length - TestSigningKey.SEED_LENGTH,
        pkcs8.length);

    TestSigningKey key = TestSigningKey.fromSeed(seed);

    assertThat(key.publicKeyBase64()).isEqualTo(vector.get("public_key_b64").asText());
    assertThat(key.keyId()).isEqualTo(vector.get("kid").asText());
  }

  @Test
  void theSeedIsCopiedNotRetained() {
    byte[] seed = new byte[TestSigningKey.SEED_LENGTH];
    TestSigningKey key = TestSigningKey.fromSeed(seed);
    String before = key.publicKeyBase64();

    Arrays.fill(seed, (byte) 1);

    assertThat(key.publicKeyBase64()).isEqualTo(before);
    byte[] message = MESSAGE;
    assertThat(MlDsa87.verify(key.publicKey(), message, key.sign(message,
        MlDsa87.Context.LICENSE_FILE), MlDsa87.Context.LICENSE_FILE)).isTrue();
  }

  @Test
  void seedOfTheWrongLengthIsRefused() {
    assertThatThrownBy(() -> TestSigningKey.fromSeed(new byte[31]))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> TestSigningKey.fromSeed(new byte[33]))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> TestSigningKey.fromSeed(null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void publicKeyIsDefensiveCopy() {
    TestSigningKey key = TestSigningKey.generate();

    key.publicKey()[0] = 0;

    assertThat(MlDsa87.isValidPublicKey(key.publicKey())).isTrue();
  }

  @Test
  void signsUnderEveryContextAndVerifiesOnlyUnderThatOne() {
    TestSigningKey key = TestSigningKey.generate();

    for (MlDsa87.Context context : MlDsa87.Context.values()) {
      byte[] signature = key.sign(MESSAGE, context);

      assertThat(signature).hasSize(MlDsa87.SIGNATURE_LENGTH);
      for (MlDsa87.Context other : MlDsa87.Context.values()) {
        assertThat(MlDsa87.verify(key.publicKey(), MESSAGE, signature, other))
            .describedAs("signed under %s, verified under %s", context, other)
            .isEqualTo(other == context);
      }
    }
  }

  @Test
  void tamperedMessageAndAnotherKeyAreRefused() {
    TestSigningKey key = TestSigningKey.generate();
    byte[] signature = key.sign(MESSAGE, MlDsa87.Context.OFFLINE_PROOF);
    byte[] tampered = MESSAGE.clone();
    tampered[0] ^= 1;

    assertThat(MlDsa87.verify(key.publicKey(), tampered, signature,
        MlDsa87.Context.OFFLINE_PROOF)).isFalse();
    assertThat(MlDsa87.verify(TestSigningKey.generate().publicKey(), MESSAGE, signature,
        MlDsa87.Context.OFFLINE_PROOF)).isFalse();
  }

  @Test
  void emptyOrCustomContextNeverVerifiesAsFormat() {
    TestSigningKey key = TestSigningKey.generate();

    for (byte[] context : new byte[][] {new byte[0], "tamga/other/v1".getBytes(
        StandardCharsets.US_ASCII)}) {
      byte[] signature = key.signWithRawContext(MESSAGE, context);

      for (MlDsa87.Context format : MlDsa87.Context.values()) {
        assertThat(MlDsa87.verify(key.publicKey(), MESSAGE, signature, format)).isFalse();
      }
    }
  }

  @Test
  void nullArgumentsAreRefused() {
    TestSigningKey key = TestSigningKey.generate();

    assertThatThrownBy(() -> key.sign(null, MlDsa87.Context.LICENSE_FILE))
        .isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> key.sign(MESSAGE, null)).isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> key.signWithRawContext(MESSAGE, null))
        .isInstanceOf(NullPointerException.class);
  }

  @Test
  void toStringShowsTheKeyIdAndNoKeyMaterial() {
    byte[] seed = new byte[TestSigningKey.SEED_LENGTH];
    Arrays.fill(seed, (byte) 0x5a);
    TestSigningKey key = TestSigningKey.fromSeed(seed);

    assertThat(key.toString()).isEqualTo("TestSigningKey[kid=" + key.keyId() + "]")
        .doesNotContain(key.publicKeyBase64());
  }
}
