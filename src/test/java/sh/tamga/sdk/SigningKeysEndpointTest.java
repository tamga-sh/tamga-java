package sh.tamga.sdk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.List;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.error.TamgaApiException;
import sh.tamga.sdk.model.SigningKey;
import sh.tamga.sdk.support.MlDsaVectors;

/** {@code GET /v1/accounts/{accountId}/signing-keys} -- the account's published key history. */
class SigningKeysEndpointTest {

  /** The server-produced vector keys, so the set's strict ML-DSA-87 checks accept them. */
  private static final String ZERO_KEY = MlDsaVectors.publicKeyBase64();
  private static final String SEQUENTIAL_KEY = MlDsaVectors.otherPublicKeyBase64();
  private static final String ZERO_KEY_ID = MlDsaVectors.keyId();
  private static final String SEQUENTIAL_KEY_ID =
      sh.tamga.sdk.crypto.MlDsa87.keyId(java.util.Base64.getDecoder().decode(SEQUENTIAL_KEY));

  private MockWebServer server;
  private TamgaClient client;

  @BeforeEach
  void setUp() throws IOException {
    server = new MockWebServer();
    server.start();
    client = TamgaClient.builder("acct-123")
        .host(server.url("/").toString())
        .auth(AuthTransport.licenseKey("lic-abc"))
        .build();
  }

  @AfterEach
  void tearDown() throws IOException {
    server.close();
  }

  private void enqueueJson(String body) {
    server.enqueue(new MockResponse.Builder()
        .code(200)
        .addHeader("Content-Type", "application/vnd.api+json")
        .body(body)
        .build());
  }

  private static String keyResource(String id, String publicKey, String status, String retired) {
    return "{\"type\":\"signing-keys\",\"id\":\"" + id + "\",\"attributes\":{"
        + "\"algorithm\":\"ml_dsa_87\",\"publicKey\":\"" + publicKey + "\",\"status\":\"" + status
        + "\",\"created\":\"2026-01-01T00:00:00Z\""
        + (retired == null ? "" : ",\"retired\":\"" + retired + "\"") + "}}";
  }

  @Test
  void listSigningKeysReadsTheAccountScopedRouteAndKeepsRetiredKeys() throws Exception {
    // Retired keys are the whole point: a file signed before the last rotation needs the key that
    // signed it, and dropping them here would reintroduce exactly the defect this route exists to
    // close.
    enqueueJson("{\"data\":["
        + keyResource(SEQUENTIAL_KEY_ID, SEQUENTIAL_KEY, "active", null) + ","
        + keyResource(ZERO_KEY_ID, ZERO_KEY, "retired", "2026-06-01T00:00:00Z") + "]}");

    List<SigningKey> keys = client.listSigningKeys();

    RecordedRequest request = server.takeRequest();
    assertThat(request.getMethod()).isEqualTo("GET");
    assertThat(request.getTarget()).isEqualTo("/v1/accounts/acct-123/signing-keys");
    assertThat(keys).hasSize(2);
    assertThat(keys.get(0).keyId()).isEqualTo(SEQUENTIAL_KEY_ID);
    assertThat(keys.get(0).isRetired()).isFalse();
    assertThat(keys.get(1).keyId()).isEqualTo(ZERO_KEY_ID);
    assertThat(keys.get(1).isRetired()).isTrue();
    assertThat(keys.get(1).publicKey()).isEqualTo(ZERO_KEY);
  }

  @Test
  void signingKeySetIndexesWhatTheRouteReturned() throws Exception {
    enqueueJson("{\"data\":["
        + keyResource(SEQUENTIAL_KEY_ID, SEQUENTIAL_KEY, "active", null) + ","
        + keyResource(ZERO_KEY_ID, ZERO_KEY, "retired", "2026-06-01T00:00:00Z") + "]}");

    SigningKeySet set = client.signingKeySet();

    assertThat(server.takeRequest().getTarget()).isEqualTo("/v1/accounts/acct-123/signing-keys");
    assertThat(set.keyIds()).containsExactly(SEQUENTIAL_KEY_ID, ZERO_KEY_ID);
    assertThat(set.mismatchedKeyIds()).isEmpty();
    assertThat(set.skippedKeyIds()).isEmpty();
  }

  @Test
  void anEmptyKeyListIsDecodedAsEmptyNotAsAnError() throws Exception {
    // The set is then empty, and verifying against it reports NoUsableSigningKeyException; the
    // listing call itself must not fail on it.
    enqueueJson("{\"data\":[]}");

    assertThat(client.listSigningKeys()).isEmpty();
    server.takeRequest();
  }

  @Test
  void licenseKeyCredentialIsRefusedByTheRoute() {
    // account.read is absent from the LicenseToken permission set, and unlike getPolicy there is
    // no sibling route reaching the same resource under a permission a license key does hold.
    server.enqueue(new MockResponse.Builder()
        .code(403)
        .addHeader("Content-Type", "application/vnd.api+json")
        .body("{\"errors\":[{\"id\":\"01920000-0000-7000-8000-000000000001\",\"status\":\"403\","
            + "\"code\":\"FORBIDDEN\",\"title\":\"t\",\"detail\":\"not allowed\"}]}")
        .build());

    assertThatThrownBy(() -> client.listSigningKeys())
        .isInstanceOf(TamgaApiException.ForbiddenException.class);
  }

  @Test
  void theReturnedListIsUnmodifiable() throws Exception {
    enqueueJson("{\"data\":[" + keyResource(ZERO_KEY_ID, ZERO_KEY, "active", null) + "]}");

    List<SigningKey> keys = client.listSigningKeys();

    assertThatThrownBy(() -> keys.add(null)).isInstanceOf(UnsupportedOperationException.class);
    server.takeRequest();
  }
}
