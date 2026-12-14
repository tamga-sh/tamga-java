package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.SigningKey;
import sh.tamga.sdk.support.MlDsaVectors;

class SigningKeySetTest {

  /** The server-produced vector key: a real ML-DSA-87 SPKI, so it passes the strict checks. */
  private static final String KEY = MlDsaVectors.publicKeyBase64();
  private static final String KEY_ID = MlDsaVectors.keyId();
  private static final String OTHER_KEY = MlDsaVectors.otherPublicKeyBase64();
  private static final String OTHER_KEY_ID =
      MlDsa87.keyId(Base64.getDecoder().decode(OTHER_KEY));

  private static SigningKey resource(String id, String algorithm, String publicKey, String status)
      throws IOException {
    String json = "{\"type\":\"signing-keys\",\"id\":\"" + id + "\",\"attributes\":{"
        + "\"algorithm\":\"" + algorithm + "\",\"publicKey\":\"" + publicKey + "\","
        + "\"status\":\"" + status + "\",\"created\":\"2026-01-01T00:00:00Z\"}}";
    return SigningKey.fromResourceNode(new ObjectMapper().readTree(json));
  }

  private static String p256SpkiBase64() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    return Base64.getEncoder().encodeToString(generator.generateKeyPair().getPublic().getEncoded());
  }

  @Test
  void pinnedKeyIndexesItselfUnderItsComputedKeyId() {
    SigningKeySet set = SigningKeySet.ofPublicKeys(KEY);

    assertThat(set.size()).isEqualTo(1);
    assertThat(set.isEmpty()).isFalse();
    assertThat(set.contains(KEY_ID)).isTrue();
    assertThat(set.keyIds()).containsExactly(KEY_ID);
    assertThat(set.skippedKeyIds()).isEmpty();
    assertThat(set.mismatchedKeyIds()).isEmpty();
  }

  @Test
  void mistypedPinnedKeyFailsLoudlyRatherThanSilently() {
    // Skipping it would produce a set that reports every genuine file as signed by an unknown
    // key, at runtime, in the field. A typo in a pinned constant must fail at startup.
    assertThatThrownBy(() -> SigningKeySet.ofPublicKeys("not base64 at all"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    assertThatThrownBy(() -> SigningKeySet.ofPublicKeys("QUJD"))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class)
        .hasMessageContaining("ML-DSA-87");
    assertThatThrownBy(() -> SigningKeySet.ofPublicKeys(Collections.singletonList((String) null)))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
  }

  /**
   * The pinned key is a trust anchor, so a key that is not an ML-DSA-87 SPKI is a configuration
   * error: a 32-byte Ed25519 key or an EC SPKI from before the migration, the bare 2592-byte key,
   * or a truncated SPKI.
   */
  @Test
  void pinnedKeyThatIsNotAnMlDsa87SpkiIsRefused() throws Exception {
    String ed25519Raw = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    byte[] spki = Base64.getDecoder().decode(KEY);
    byte[] truncated = Arrays.copyOf(spki, 2613);
    String rawKey = Base64.getEncoder().encodeToString(Arrays.copyOfRange(spki, 22, 2614));

    for (String bad : new String[] {ed25519Raw, p256SpkiBase64(), rawKey,
        Base64.getEncoder().encodeToString(truncated)}) {
      assertThatThrownBy(() -> SigningKeySet.ofPublicKeys(bad)).as(bad)
          .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);
    }
  }

  @Test
  void fetchedKeySetComputesEachKeyIdFromTheKeyItself() throws IOException {
    SigningKeySet set = SigningKeySet.of(
        Collections.singletonList(resource(KEY_ID, "ml_dsa_87", KEY, "retired")));

    assertThat(set.keyIds()).containsExactly(KEY_ID);
    assertThat(set.contains(KEY_ID)).isTrue();
    assertThat(set.find(KEY_ID).publicKey()).isEqualTo(Base64.getDecoder().decode(KEY));
  }

  @Test
  void servedKeyIdThatDisagreesWithTheKeyIsSkippedAndReported() throws IOException {
    // A mismatch is a server-side fault no client can fix, and no client can tell which id the
    // account meant. The row is skipped -- neither id finds it -- and reported twice over.
    SigningKeySet set = SigningKeySet.of(Arrays.asList(
        resource("deadbeefdeadbeef", "ml_dsa_87", KEY, "active"),
        resource(OTHER_KEY_ID, "ml_dsa_87", OTHER_KEY, "active")));

    assertThat(set.size()).isEqualTo(1);
    assertThat(set.keyIds()).containsExactly(OTHER_KEY_ID);
    assertThat(set.mismatchedKeyIds()).containsExactly("deadbeefdeadbeef");
    assertThat(set.skippedKeyIds()).containsExactly("deadbeefdeadbeef");
    assertThat(set.contains("deadbeefdeadbeef")).isFalse();
    assertThat(set.contains(KEY_ID)).isFalse();
  }

  @Test
  void anUppercaseServedIdIsMismatchNotSpellingOfTheSameKey() throws IOException {
    SigningKeySet set = SigningKeySet.of(Collections.singletonList(
        resource(KEY_ID.toUpperCase(Locale.ROOT), "ml_dsa_87", KEY, "active")));

    assertThat(set.isEmpty()).isTrue();
    assertThat(set.mismatchedKeyIds()).containsExactly(KEY_ID.toUpperCase(Locale.ROOT));
  }

  @Test
  void consistentlyLabelledKeySetReportsNoMismatch() throws IOException {
    SigningKeySet set = SigningKeySet.of(
        Collections.singletonList(resource(KEY_ID, "ml_dsa_87", KEY, "active")));

    assertThat(set.mismatchedKeyIds()).isEmpty();
  }

  @Test
  void oneUnusablePublishedKeyDoesNotStrandTheOthers() throws IOException {
    // A future algorithm, a retired algorithm and a key that does not decode are skipped; the
    // ML-DSA-87 rows around them still verify their files. Failing the whole set would strand every
    // file the account signed.
    SigningKeySet set = SigningKeySet.of(Arrays.asList(
        resource("0000000000000000", "ml-dsa-44", KEY, "active"),
        resource("1111111111111111", "ml_dsa_87", "!!!not base64!!!", "active"),
        resource("5555555555555555", "ed25519", KEY, "active"),
        resource("7777777777777777", "ecdsa_p384", KEY, "active"),
        resource(KEY_ID, "ml_dsa_87", KEY, "retired")));

    assertThat(set.size()).isEqualTo(1);
    assertThat(set.contains(KEY_ID)).isTrue();
    assertThat(set.contains("0000000000000000")).isFalse();
    assertThat(set.contains("1111111111111111")).isFalse();
    assertThat(set.contains("5555555555555555")).isFalse();
    assertThat(set.contains("7777777777777777")).isFalse();
    assertThat(set.skippedKeyIds()).containsExactly("0000000000000000", "1111111111111111",
        "5555555555555555", "7777777777777777");
  }

  @Test
  void keyThatIsNotAnMlDsa87SpkiIsSkippedEvenWhenItDecodes() throws Exception {
    // A 3-byte blob, an Ed25519-length blob and a P-256 SPKI all decode as base64, and none can
    // verify an ML-DSA-87 signature -- letting them in only yields a candidate that never verifies.
    SigningKeySet set = SigningKeySet.of(Arrays.asList(
        resource("3333333333333333", "ml_dsa_87", "QUJD", "active"),
        resource("4444444444444444", "ml_dsa_87",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "active"),
        resource("6666666666666666", "ml_dsa_87", p256SpkiBase64(), "active")));

    assertThat(set.isEmpty()).isTrue();
    assertThat(set.skippedKeyIds())
        .containsExactly("3333333333333333", "4444444444444444", "6666666666666666");
  }

  @Test
  void keyIdMatchingIsExactAndCaseSensitive() {
    SigningKeySet set = SigningKeySet.ofPublicKeys(KEY);

    assertThat(set.contains(KEY_ID.toUpperCase(Locale.ROOT))).isFalse();
    assertThat(set.contains(KEY_ID.substring(1))).isFalse();
    assertThat(set.contains("")).isFalse();
    assertThat(set.contains(null)).isFalse();
  }

  @Test
  void anEmptySetIsBuildableAndFindsNothing() {
    assertThat(SigningKeySet.empty().isEmpty()).isTrue();
    assertThat(SigningKeySet.empty().size()).isZero();
    assertThat(SigningKeySet.empty().contains(KEY_ID)).isFalse();
    assertThat(SigningKeySet.of(null).isEmpty()).isTrue();
    assertThat(SigningKeySet.of(Collections.<SigningKey>emptyList()).isEmpty()).isTrue();
    assertThat(SigningKeySet.ofPublicKeys((String[]) null).isEmpty()).isTrue();
    assertThat(SigningKeySet.ofPublicKeys((java.util.Collection<String>) null).isEmpty()).isTrue();
  }

  @Test
  void resourceMissingItsIdOrPublicKeyIsSkippedRatherThanCrashing() throws IOException {
    SigningKey noPublicKey = SigningKey.fromResourceNode(new ObjectMapper().readTree(
        "{\"type\":\"signing-keys\",\"id\":\"4444444444444444\",\"attributes\":{"
            + "\"algorithm\":\"ecdsa_p384\",\"status\":\"active\"}}"));
    SigningKey noId = SigningKey.fromResourceNode(new ObjectMapper().readTree(
        "{\"type\":\"signing-keys\",\"attributes\":{\"algorithm\":\"ecdsa_p384\","
            + "\"publicKey\":\"" + KEY + "\",\"status\":\"active\"}}"));

    SigningKeySet set = SigningKeySet.of(Arrays.asList(noPublicKey, noId, null));

    assertThat(set.isEmpty()).isTrue();
    assertThat(set.skippedKeyIds()).containsExactly("4444444444444444", "null", "(null)");
  }

  @Test
  void theSetHoldsEveryKeyItWasGivenInOrder() {
    SigningKeySet set = SigningKeySet.ofPublicKeys(KEY, OTHER_KEY);

    assertThat(set.keyIds()).containsExactly(KEY_ID, OTHER_KEY_ID);
    assertThat(set.size()).isEqualTo(2);
  }

  @Test
  void theSetIsImmutableFromOutside() {
    SigningKeySet set = SigningKeySet.ofPublicKeys(KEY);

    assertThatThrownBy(() -> set.keyIds().add("x"))
        .isInstanceOf(UnsupportedOperationException.class);
    assertThatThrownBy(() -> set.skippedKeyIds().add("x"))
        .isInstanceOf(UnsupportedOperationException.class);
    assertThatThrownBy(() -> set.mismatchedKeyIds().add("x"))
        .isInstanceOf(UnsupportedOperationException.class);
  }

  @Test
  void handingOutKeyBytesCannotMutateTheSet() {
    // find() is package-private and hands back a copy: a verifier that scribbled on the array it
    // was given must not be able to corrupt every later verification through the same set.
    SigningKeySet set = SigningKeySet.ofPublicKeys(KEY);
    SigningKeySet.Entry entry = set.find(KEY_ID);

    byte[] first = entry.publicKey();
    Arrays.fill(first, (byte) 0x7f);

    assertThat(entry.publicKey()).isEqualTo(Base64.getDecoder().decode(KEY));
  }

  @Test
  void verifiesWithLiveKeyIgnoresRetiredKeys() {
    sh.tamga.sdk.testing.TestSigningKey signer = sh.tamga.sdk.testing.TestSigningKey.generate();
    byte[] message = {1, 2, 3};
    byte[] signature = signer.sign(message, MlDsa87.Context.OFFLINE_BUNDLE);
    SigningKeySet live = sh.tamga.sdk.testing.TestKeySets.active(signer);
    SigningKeySet retired = sh.tamga.sdk.testing.TestKeySets.withRetired(
        sh.tamga.sdk.testing.TestSigningKey.generate(), signer);

    assertThat(live.verifiesWithLiveKey(message, signature, MlDsa87.Context.OFFLINE_BUNDLE))
        .isTrue();
    assertThat(retired.verifiesWithLiveKey(message, signature, MlDsa87.Context.OFFLINE_BUNDLE))
        .isFalse();
    assertThat(retired.verifiesWithAnyKey(message, signature, MlDsa87.Context.OFFLINE_BUNDLE))
        .isTrue();
    assertThat(live.verifiesWithLiveKey(message, signature, MlDsa87.Context.LICENSE_FILE))
        .isFalse();
  }
}
