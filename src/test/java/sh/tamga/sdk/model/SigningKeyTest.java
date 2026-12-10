package sh.tamga.sdk.model;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class SigningKeyTest {

  private static final String KEY_SPKI = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

  private static SigningKey decode(String json) throws IOException {
    return SigningKey.fromResourceNode(new ObjectMapper().readTree(json));
  }

  @Test
  void theResourceIdIsTheKeyIdNotUuid() throws IOException {
    // The server sets id: k.kid -- the same value an offline file's kid claim carries. Reading it
    // as an opaque uuid and hashing the key locally instead would disagree with the server the
    // moment the two ever differ.
    SigningKey key = decode("{\"type\":\"signing-keys\",\"id\":\"51643eac9777b63a\","
        + "\"attributes\":{\"algorithm\":\"ml_dsa_87\",\"publicKey\":\"" + KEY_SPKI + "\","
        + "\"status\":\"retired\",\"created\":\"2026-01-01T00:00:00Z\","
        + "\"retired\":\"2026-06-01T00:00:00Z\"}}");

    assertThat(key.keyId()).isEqualTo("51643eac9777b63a");
    assertThat(key.algorithm()).isEqualTo("ml_dsa_87");
    assertThat(key.publicKey()).isEqualTo(KEY_SPKI);
    assertThat(key.status()).isEqualTo("retired");
    assertThat(key.isRetired()).isTrue();
    assertThat(key.isLive()).isFalse();
    assertThat(key.created()).isEqualTo(Instant.parse("2026-01-01T00:00:00Z"));
    assertThat(key.retired()).isEqualTo(Instant.parse("2026-06-01T00:00:00Z"));
  }

  @Test
  void thePublicKeyFieldIsCamelCaseAloneInSnakeCaseBag() throws IOException {
    // accounts/serializer.rs renames exactly one field. Reading public_key here yields null and
    // nothing else complains -- the same trap the release resource sets from the other direction.
    SigningKey snakeCase = decode("{\"type\":\"signing-keys\",\"id\":\"51643eac9777b63a\","
        + "\"attributes\":{\"algorithm\":\"ml_dsa_87\",\"public_key\":\"" + KEY_SPKI + "\","
        + "\"status\":\"active\"}}");

    assertThat(snakeCase.publicKey()).isNull();
  }

  @Test
  void anActiveKeyOmitsRetiredEntirelyRatherThanNullingIt() throws IOException {
    SigningKey key = decode("{\"type\":\"signing-keys\",\"id\":\"51643eac9777b63a\","
        + "\"attributes\":{\"algorithm\":\"ml_dsa_87\",\"publicKey\":\"" + KEY_SPKI + "\","
        + "\"status\":\"active\",\"created\":\"2026-01-01T00:00:00Z\"}}");

    assertThat(key.retired()).isNull();
    assertThat(key.isRetired()).isFalse();
    assertThat(key.isLive()).isTrue();
  }

  @Test
  void anUnknownAlgorithmOrStatusStillDecodes() throws IOException {
    // Open strings, not enums: a future algorithm must not fail the whole key set and strand every
    // file the account has already signed.
    SigningKey key = decode("{\"type\":\"signing-keys\",\"id\":\"0011223344556677\","
        + "\"attributes\":{\"algorithm\":\"ml-dsa-44\",\"publicKey\":\"AAAA\","
        + "\"status\":\"compromised\"}}");

    assertThat(key.algorithm()).isEqualTo("ml-dsa-44");
    assertThat(key.status()).isEqualTo("compromised");
    assertThat(key.isRetired()).isFalse();
    // Not retired, and still not live: liveness is an allowlist of exactly "active".
    assertThat(key.isLive()).isFalse();
  }

  @Test
  void missingOrNullResourceDecodesToNull() throws IOException {
    assertThat(SigningKey.fromResourceNode(null)).isNull();
    assertThat(decode("null")).isNull();
  }

  @Test
  void pinnedKeyCarriesTheDefaultsItsAccessorsReport() {
    SigningKey key = SigningKey.mlDsa87("51643eac9777b63a", KEY_SPKI);

    assertThat(key.keyId()).isEqualTo("51643eac9777b63a");
    assertThat(key.algorithm()).isEqualTo(SigningKey.ML_DSA_87_ALGORITHM);
    assertThat(key.status()).isEqualTo(SigningKey.ACTIVE_STATUS);
    assertThat(key.isLive()).isTrue();
    assertThat(key.publicKey()).isEqualTo(KEY_SPKI);
    assertThat(key.created()).isNull();
    assertThat(key.retired()).isNull();
  }

  @Test
  void equalityIsByIdentityFieldsNotTimestamps() {
    SigningKey first = SigningKey.mlDsa87("51643eac9777b63a", KEY_SPKI);
    SigningKey second = SigningKey.mlDsa87("51643eac9777b63a", KEY_SPKI);
    SigningKey other = SigningKey.mlDsa87("0011223344556677", KEY_SPKI);

    assertThat(first).isEqualTo(second).hasSameHashCodeAs(second);
    assertThat(first).isNotEqualTo(other);
    assertThat(first).isNotEqualTo("51643eac9777b63a");
    assertThat(first).isEqualTo(first);
  }

  @Test
  void liveIsExactlyActiveWithNoRetiredTime() throws IOException {
    String[][] cases = {
        {"\"status\":\"active\"", "true"},
        {"\"status\":\"active\",\"retired\":null", "true"},
        {"\"status\":\"active\",\"retired\":\"2026-02-01T00:00:00Z\"", "false"},
        {"\"status\":\"retired\"", "false"},
        {"\"status\":\"Active\"", "false"},
        {"\"status\":\"\"", "false"},
        {"\"status\":null", "false"},
        {"\"algorithm\":\"ml_dsa_87\"", "false"}};

    for (String[] c : cases) {
      SigningKey key = SigningKey.fromResourceNode(new ObjectMapper().readTree(
          "{\"type\":\"signing-keys\",\"id\":\"0f0f0f0f0f0f0f0f\",\"attributes\":{" + c[0]
              + "}}"));
      assertThat(key.isLive()).as(c[0]).isEqualTo(Boolean.parseBoolean(c[1]));
    }
  }
}
