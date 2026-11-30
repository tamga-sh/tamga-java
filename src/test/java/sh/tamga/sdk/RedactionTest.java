package sh.tamga.sdk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import mockwebserver3.MockWebServer;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.error.TamgaTransportException;
import sh.tamga.sdk.model.License;
import sh.tamga.sdk.model.ValidationResult;

/** A credential must not be recoverable from anything a log line, debugger or exception prints. */
class RedactionTest {

  private static final String SECRET = "S3CR3T-credential-value-9f8e7d";

  private static String chain(Throwable thrown) {
    StringBuilder all = new StringBuilder();
    for (Throwable t = thrown; t != null; t = t.getCause()) {
      all.append(t).append('\n');
    }
    return all.toString();
  }

  @Test
  void everyAuthTransportPrintsItsSchemeAndNeverItsCredential() {
    List<AuthTransport> transports = Arrays.asList(
        AuthTransport.bearer(SECRET),
        AuthTransport.basicEmailPassword("user@example.com", SECRET),
        AuthTransport.basicToken(SECRET),
        AuthTransport.basicLicenseKey(SECRET),
        AuthTransport.licenseKey(SECRET),
        AuthTransport.sessionCookie(SECRET),
        AuthTransport.queryParam(SECRET));

    for (AuthTransport transport : transports) {
      assertThat(transport.toString()).contains("***").doesNotContain(SECRET);
      String encoded = java.util.Base64.getEncoder()
          .encodeToString(SECRET.getBytes(java.nio.charset.StandardCharsets.UTF_8));
      assertThat(transport.toString()).doesNotContain(encoded);
    }
  }

  @Test
  void theBuilderAndTheClientPrintNoCredentialAndNoOtp() {
    TamgaClient.Builder builder = TamgaClient.builder("acct-1")
        .auth(AuthTransport.licenseKey(SECRET)).otp(SECRET);

    assertThat(builder.toString()).doesNotContain(SECRET).contains("acct-1");
    assertThat(builder.build().toString()).doesNotContain(SECRET).contains("acct-1");
  }

  @Test
  void hostWithEmbeddedUserinfoDoesNotPrintItsPassword() {
    TamgaClient client = TamgaClient.builder("acct-1").host("https://user:" + SECRET + "@host.test")
        .auth(AuthTransport.licenseKey("k")).build();

    assertThat(client.toString()).doesNotContain(SECRET);
  }

  @Test
  void theLicenseModelPrintsNoKey() {
    License license = License.fromResourceNode(sh.tamga.sdk.model.TamgaJsonMapper.instance()
        .createObjectNode().put("id", "lic-1").set("attributes",
            sh.tamga.sdk.model.TamgaJsonMapper.instance().createObjectNode()
                .put("key", SECRET).put("status", "ACTIVE")));

    assertThat(license.key()).isEqualTo(SECRET);
    assertThat(license.toString()).doesNotContain(SECRET).contains("***").contains("lic-1");
  }

  @Test
  void validationResultPrintsNoKeyEither() {
    License license = License.fromResourceNode(sh.tamga.sdk.model.TamgaJsonMapper.instance()
        .createObjectNode().set("attributes",
            sh.tamga.sdk.model.TamgaJsonMapper.instance().createObjectNode().put("key", SECRET)));

    assertThat(new ValidationResult(license, null).license().toString()).doesNotContain(SECRET);
  }

  @Test
  void transportErrorUnderQueryAuthNamesNeitherTheTokenNorTheQueryString() throws IOException {
    MockWebServer unused = new MockWebServer();
    unused.start();
    String closedHost = unused.url("/").toString();
    unused.close();
    TamgaClient client = TamgaClient.builder("acct-1").host(closedHost)
        .auth(AuthTransport.queryParam(SECRET)).maxRetries(0)
        .timeout(Duration.ofSeconds(5)).build();

    assertThatThrownBy(() -> client.getLicense("lic-1"))
        .isInstanceOf(TamgaTransportException.class)
        .satisfies(e -> {
          assertThat(e.getMessage()).doesNotContain(SECRET).doesNotContain("token=");
          assertThat(chain(e)).doesNotContain(SECRET).doesNotContain("token=");
        });
  }
}
