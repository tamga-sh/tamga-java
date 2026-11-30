package sh.tamga.sdk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.util.Collections;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.error.TamgaActivationRejectedException;
import sh.tamga.sdk.error.TamgaApiException;
import sh.tamga.sdk.error.TamgaMachineOverLimitException;
import sh.tamga.sdk.error.TamgaResponseSignatureException;
import sh.tamga.sdk.model.ActivationResult;
import sh.tamga.sdk.model.CheckOutOptions;
import sh.tamga.sdk.model.CreateMachineOptions;
import sh.tamga.sdk.model.OfflineProofResult;
import sh.tamga.sdk.model.Scope;
import sh.tamga.sdk.model.ValidateOptions;
import sh.tamga.sdk.model.ValidationCode;
import sh.tamga.sdk.model.ValidationResult;
import sh.tamga.sdk.support.Vectors;

/** Product pin, scope assertion, activation rollback, response signing and checkout defaults. */
class TamgaClientHardeningTest {

  private static final String PRODUCT = "01936f3e-0000-7000-8000-00000000d001";
  private static final String OTHER_PRODUCT = "01936f3e-0000-7000-8000-00000000d999";
  private static final String POLICY = "01936f3e-0000-7000-8000-00000000c001";
  private static final ObjectMapper JSON = new ObjectMapper();

  private MockWebServer server;

  @BeforeEach
  void setUp() throws IOException {
    server = new MockWebServer();
    server.start();
  }

  @AfterEach
  void tearDown() throws IOException {
    server.close();
  }

  private TamgaClient.Builder builder() {
    return TamgaClient.builder("acct-123").host(server.url("/").toString())
        .auth(AuthTransport.licenseKey("lic-abc"));
  }

  private void enqueue(String body) {
    server.enqueue(new MockResponse.Builder().code(200)
        .addHeader("Content-Type", "application/vnd.api+json").body(body).build());
  }

  private void enqueueError(int status, String code) {
    server.enqueue(new MockResponse.Builder().code(status)
        .addHeader("Content-Type", "application/vnd.api+json")
        .body("{\"errors\":[{\"id\":\"e\",\"status\":\"" + status + "\",\"code\":\"" + code
            + "\",\"title\":\"t\",\"detail\":\"d\"}]}").build());
  }

  private static String validation(String productId, String code, boolean valid) {
    return "{\"data\":{\"id\":\"lic-1\",\"type\":\"licenses\",\"attributes\":{\"key\":\"K\","
        + "\"status\":\"ACTIVE\",\"policy_id\":\"" + POLICY + "\",\"product_id\":\"" + productId
        + "\"}},\"meta\":{\"ts\":\"2026-08-20T10:00:00Z\",\"valid\":" + valid
        + ",\"detail\":\"d\",\"code\":\"" + code + "\"}}";
  }

  private static String machineBody() {
    return "{\"data\":{\"id\":\"mach-1\",\"type\":\"machines\",\"attributes\":"
        + "{\"fingerprint\":\"fp-1\",\"heartbeat_status\":\"NOT_STARTED\"}}}";
  }

  private JsonNode body(RecordedRequest request) throws IOException {
    return JSON.readTree(java.util.Objects.requireNonNull(request.getBody()).utf8());
  }

  // ------------------------------------------------------------- validate-key scope (B5.1)

  @Test
  void validateByKeySendsTheScopeAsTopLevelMember() throws Exception {
    enqueue(validation(PRODUCT, "VALID", true));

    builder().build().validateByKey("KEY-1", Scope.none().withProduct(PRODUCT).withPolicy(POLICY));

    JsonNode sent = body(server.takeRequest());
    assertThat(sent.get("key").asText()).isEqualTo("KEY-1");
    assertThat(sent.get("scope").get("product").asText()).isEqualTo(PRODUCT);
    assertThat(sent.get("scope").get("policy").asText()).isEqualTo(POLICY);
  }

  @Test
  void validateByKeyWithoutScopeKeepsTheOldFlatBody() throws Exception {
    enqueue(validation(PRODUCT, "VALID", true));

    builder().build().validateByKey("KEY-1");

    JsonNode sent = body(server.takeRequest());
    assertThat(sent.has("scope")).isFalse();
    assertThat(sent.get("key").asText()).isEqualTo("KEY-1");
  }

  @Test
  void validateByKeyDropsTheUnsendableVersionAndChecksumScope() throws Exception {
    enqueue(validation(PRODUCT, "VALID", true));

    @SuppressWarnings("deprecation")
    Scope scope = Scope.none().withVersion("1.0.0").withChecksum("abc");
    builder().build().validateByKey("KEY-1", scope);

    assertThat(body(server.takeRequest()).has("scope")).isFalse();
  }

  // ------------------------------------------------------------- product pin (B2)

  @Test
  void pinnedClientMergesItsProductIntoEveryScopedValidation() throws Exception {
    TamgaClient client = builder().productId(PRODUCT).build();
    enqueue(validation(PRODUCT, "VALID", true));
    enqueue(validation(PRODUCT, "VALID", true));

    client.validateByKey("KEY-1");
    client.validateById("lic-1", ValidateOptions.defaults());

    assertThat(body(server.takeRequest()).get("scope").get("product").asText()).isEqualTo(PRODUCT);
    assertThat(body(server.takeRequest()).get("meta").get("scope").get("product").asText())
        .isEqualTo(PRODUCT);
  }

  @Test
  void anExplicitProductInTheScopeWinsOverThePin() throws Exception {
    enqueue(validation(OTHER_PRODUCT, "VALID", true));

    builder().productId(PRODUCT).build().validateByKey("KEY-1",
        Scope.none().withProduct(OTHER_PRODUCT));

    assertThat(body(server.takeRequest()).get("scope").get("product").asText())
        .isEqualTo(OTHER_PRODUCT);
  }

  // ------------------------------------------------------------- client-side assertion (B5.2)

  @Test
  void validReplyForAnotherProductBecomesProductScopeMismatch() throws Exception {
    // What an old server that ignores scope on validate-key answers.
    enqueue(validation(OTHER_PRODUCT, "VALID", true));

    ValidationResult result = builder().productId(PRODUCT).build().validateByKey("KEY-1");

    assertThat(result.valid()).isFalse();
    assertThat(result.meta().code()).isEqualTo(ValidationCode.PRODUCT_SCOPE_MISMATCH);
  }

  @Test
  void validReplyForAnotherPolicyBecomesPolicyScopeMismatch() throws Exception {
    enqueue(validation(PRODUCT, "VALID", true));

    ValidationResult result = builder().build().validateById("lic-1",
        ValidateOptions.defaults().withScope(Scope.none().withPolicy("another-policy")));

    assertThat(result.valid()).isFalse();
    assertThat(result.meta().code()).isEqualTo(ValidationCode.POLICY_SCOPE_MISMATCH);
  }

  @Test
  void theAssertionIsSilentWhenTheResponseCarriesNoProductId() throws Exception {
    enqueue("{\"data\":{\"id\":\"lic-1\",\"type\":\"licenses\",\"attributes\":{\"key\":\"K\"}},"
        + "\"meta\":{\"ts\":\"2026-08-20T10:00:00Z\",\"valid\":true,\"detail\":\"d\","
        + "\"code\":\"VALID\"}}");

    ValidationResult result = builder().productId(PRODUCT).build().validateByKey("KEY-1");

    assertThat(result.valid()).isTrue();
  }

  @Test
  void matchingProductPassesTheAssertionUntouched() throws Exception {
    enqueue(validation(PRODUCT, "VALID", true));

    ValidationResult result = builder().productId(PRODUCT).build().validateByKey("KEY-1");

    assertThat(result.valid()).isTrue();
    assertThat(result.license().productId()).isEqualTo(PRODUCT);
    assertThat(result.license().policyId()).isEqualTo(POLICY);
  }

  // ------------------------------------------------------------- activateMachine (B5.3)

  @ParameterizedTest
  @ValueSource(strings = {"SUSPENDED", "EXPIRED", "ENTITLEMENTS_MISSING",
      "FINGERPRINT_SCOPE_MISMATCH", "USER_SCOPE_MISMATCH"})
  void activateMachineRollsBackOnAnyNonValidVerdict(String code) throws Exception {
    enqueue(machineBody());
    enqueue(validation(PRODUCT, code, false));
    server.enqueue(new MockResponse.Builder().code(204).build());

    assertThatThrownBy(() -> builder().build()
        .activateMachine(CreateMachineOptions.of("fp-1", "lic-1"), null))
        .isInstanceOf(TamgaActivationRejectedException.class)
        .satisfies(e -> {
          TamgaActivationRejectedException rejected = (TamgaActivationRejectedException) e;
          assertThat(rejected.code()).isEqualTo(ValidationCode.valueOf(code));
          assertThat(rejected.rolledBack()).isTrue();
          assertThat(rejected.rollbackFailure()).isNull();
        });

    server.takeRequest();
    server.takeRequest();
    assertThat(server.takeRequest().getMethod()).isEqualTo("DELETE");
  }

  @Test
  void activateMachineRollsBackWhenTheProductScopeMismatchIsOnlyCaughtClientSide()
      throws Exception {
    enqueue(machineBody());
    enqueue(validation(OTHER_PRODUCT, "VALID", true));
    server.enqueue(new MockResponse.Builder().code(204).build());

    assertThatThrownBy(() -> builder().productId(PRODUCT).build()
        .activateMachine(CreateMachineOptions.of("fp-1", "lic-1"), null))
        .isInstanceOf(TamgaActivationRejectedException.class)
        .satisfies(e -> assertThat(((TamgaActivationRejectedException) e).code())
            .isEqualTo(ValidationCode.PRODUCT_SCOPE_MISMATCH));
    server.takeRequest();
    server.takeRequest();
    assertThat(server.takeRequest().getMethod()).isEqualTo("DELETE");
  }

  @Test
  void failedRollbackIsReportedAlongsideTheVerdictNeverSwallowed() throws Exception {
    enqueue(machineBody());
    enqueue(validation(PRODUCT, "SUSPENDED", false));
    enqueueError(500, "INTERNAL_SERVER_ERROR");

    assertThatThrownBy(() -> builder().build()
        .activateMachine(CreateMachineOptions.of("fp-1", "lic-1"), null))
        .isInstanceOf(TamgaActivationRejectedException.class)
        .satisfies(e -> {
          TamgaActivationRejectedException rejected = (TamgaActivationRejectedException) e;
          assertThat(rejected.code()).isEqualTo(ValidationCode.SUSPENDED);
          assertThat(rejected.rolledBack()).isFalse();
          assertThat(rejected.rollbackFailure())
              .isInstanceOf(TamgaApiException.InternalServerErrorException.class);
          assertThat(rejected.getCause()).isSameAs(rejected.rollbackFailure());
          assertThat(rejected.machine().id()).isEqualTo("mach-1");
          assertThat(rejected.getMessage()).contains("could NOT be removed");
        });
  }

  @Test
  void failedRollbackOfAnOverLimitVerdictIsReportedToo() throws Exception {
    enqueue(machineBody());
    enqueue(validation(PRODUCT, "TOO_MANY_MACHINES", false));
    enqueueError(500, "INTERNAL_SERVER_ERROR");

    assertThatThrownBy(() -> builder().build()
        .activateMachine(CreateMachineOptions.of("fp-1", "lic-1"), null))
        .isInstanceOf(TamgaMachineOverLimitException.class)
        .satisfies(e -> {
          TamgaMachineOverLimitException limit = (TamgaMachineOverLimitException) e;
          assertThat(limit.rolledBack()).isFalse();
          assertThat(limit.rollbackFailure()).isNotNull();
          assertThat(limit.getSuppressed()).hasSize(1);
        });
  }

  @Test
  void activateMachineStillSucceedsOnValidVerdictAndOnHeartbeatNotStartedVerdict()
      throws Exception {
    enqueue(machineBody());
    enqueue(validation(PRODUCT, "VALID", true));
    enqueue(machineBody());
    enqueue(validation(PRODUCT, "HEARTBEAT_NOT_STARTED", false));

    ActivationResult valid = builder().build()
        .activateMachine(CreateMachineOptions.of("fp-1", "lic-1"), null);
    ActivationResult fresh = builder().build()
        .activateMachine(CreateMachineOptions.of("fp-1", "lic-1"), null);

    assertThat(valid.meta().code()).isEqualTo(ValidationCode.VALID);
    assertThat(fresh.meta().code()).isEqualTo(ValidationCode.HEARTBEAT_NOT_STARTED);
    assertThat(server.getRequestCount()).isEqualTo(4);
  }

  @Test
  void activateMachineSendsTheClientsProductPinInItsValidationScope() throws Exception {
    enqueue(machineBody());
    enqueue(validation(PRODUCT, "VALID", true));

    builder().productId(PRODUCT).build()
        .activateMachine(CreateMachineOptions.of("fp-1", "lic-1"), null);

    server.takeRequest();
    assertThat(body(server.takeRequest()).get("meta").get("scope").get("product").asText())
        .isEqualTo(PRODUCT);
  }

  // ------------------------------------------------------------- response signing (A5, B5.4)

  private static final JsonNode SIGNING = Vectors.load("response-signature.json");

  private TamgaClient signingClient(JsonNode vector, boolean require) {
    String nonce = vector.get("request").get("tamga_accept_signature").asText()
        .replaceAll(".*nonce=\"([^\"]+)\".*", "$1");
    return TamgaClient.builder("01936f3e-0000-7000-8000-00000000a001")
        .host(server.url("/").toString()).auth(AuthTransport.licenseKey("lic-abc"))
        .productId(SIGNING.get("expected_product_id").asText())
        .responseSigning(SigningKeySet.ofPublicKeys(SIGNING.get("public_key_b64").asText()),
            require)
        .nonceSource(() -> nonce).build();
  }

  private void enqueueSigned(JsonNode vector) {
    JsonNode response = vector.get("response");
    MockResponse.Builder builder = new MockResponse.Builder().code(response.get("status").asInt())
        .addHeader("Content-Type", "application/vnd.api+json")
        .body(response.get("body").asText());
    response.get("headers").fields().forEachRemaining(
        header -> builder.addHeader(header.getKey(), header.getValue().asText()));
    server.enqueue(builder.build());
  }

  private ValidationResult validateLikeTheVector(TamgaClient client, JsonNode vector) {
    String path = vector.get("request").get("path").asText();
    return path.endsWith("/validate-key") ? client.validateByKey("KEY-1")
        : client.validateById("01936f3e-0000-7000-8000-00000000b001", ValidateOptions.defaults());
  }

  @Test
  void everyVectorCaseGivesTheExpectedOutcomeThroughTheClient() throws Exception {
    for (JsonNode vector : SIGNING.get("cases")) {
      String name = vector.get("name").asText();
      enqueueSigned(vector);
      TamgaClient client = signingClient(vector, true);

      switch (name) {
        case "valid":
          ValidationResult ok = validateLikeTheVector(client, vector);
          assertThat(ok.valid()).describedAs(name).isTrue();
          break;
        case "valid_but_other_product":
          ValidationResult other = validateLikeTheVector(client, vector);
          assertThat(other.valid()).describedAs(name).isFalse();
          assertThat(other.meta().code()).isEqualTo(ValidationCode.PRODUCT_SCOPE_MISMATCH);
          break;
        default:
          assertThatThrownBy(() -> validateLikeTheVector(client, vector)).describedAs(name)
              .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
      }

      RecordedRequest request = server.takeRequest();
      assertThat(request.getHeaders().get("Tamga-Accept-Signature")).describedAs(name)
          .isEqualTo(vector.get("request").get("tamga_accept_signature").asText());
    }
  }

  @Test
  void anUnsignedReplyIsMissingWhenRequiredAndPassedThroughOtherwise() throws Exception {
    JsonNode good = SIGNING.get("cases").get(0);
    String body = good.get("response").get("body").asText();
    enqueue(body);
    enqueue(body);

    assertThatThrownBy(() -> signingClient(good, true).validateByKey("KEY-1"))
        .isInstanceOf(TamgaResponseSignatureException.MissingException.class)
        .satisfies(e -> assertThat(((TamgaResponseSignatureException) e).errorCode())
            .isEqualTo("RESPONSE_SIGNATURE_MISSING"));
    assertThat(signingClient(good, false).validateByKey("KEY-1").valid()).isTrue();
  }

  @Test
  void anErrorResponseIsNotTreatedAsMissingSignature() throws Exception {
    enqueueError(401, "LICENSE_SUSPENDED");

    assertThatThrownBy(() -> signingClient(SIGNING.get("cases").get(0), true).validateByKey("K"))
        .isInstanceOf(TamgaApiException.LicenseSuspendedException.class);
  }

  @Test
  void clientWithoutSigningNeverSendsTheHeaderOrDemandsSignature() throws Exception {
    enqueue(validation(PRODUCT, "VALID", true));

    builder().build().validateByKey("KEY-1");

    assertThat(server.takeRequest().getHeaders().get("Tamga-Accept-Signature")).isNull();
  }

  @Test
  void eachRequestGetsFreshNonce() throws Exception {
    TamgaClient client = builder().responseSigning(
        SigningKeySet.ofPublicKeys(SIGNING.get("public_key_b64").asText()), false).build();
    enqueue(validation(PRODUCT, "VALID", true));
    enqueue(validation(PRODUCT, "VALID", true));

    client.validateByKey("KEY-1");
    client.validateByKey("KEY-1");

    String first = server.takeRequest().getHeaders().get("Tamga-Accept-Signature");
    String second = server.takeRequest().getHeaders().get("Tamga-Accept-Signature");
    assertThat(first).startsWith("algorithm=\"ed25519\"; nonce=\"");
    assertThat(first).isNotEqualTo(second);
  }

  // ------------------------------------------------------------- checkout (B5.5) and proof (A6)

  @Test
  void licenseKeyClientEncryptsByDefaultAndTokenClientDoesNot() throws Exception {
    server.enqueue(new MockResponse.Builder().code(200).body("PEM").build());
    server.enqueue(new MockResponse.Builder().code(200).body("PEM").build());
    server.enqueue(new MockResponse.Builder().code(200).body("PEM").build());

    builder().build().checkOutLicense("lic-1", null);
    builder().auth(AuthTransport.bearer("tok")).build().checkOutLicense("lic-1", null);
    builder().build().checkOutLicense("lic-1", CheckOutOptions.defaults().withEncrypt(false));

    assertThat(server.takeRequest().getUrl().queryParameter("encrypt")).isEqualTo("true");
    assertThat(server.takeRequest().getUrl().queryParameter("encrypt")).isEqualTo("false");
    assertThat(server.takeRequest().getUrl().queryParameter("encrypt")).isEqualTo("false");
  }

  @Test
  void theTtlStillPassesThroughUnderTheEncryptedDefault() throws Exception {
    server.enqueue(new MockResponse.Builder().code(200).body("PEM").build());

    builder().build().checkOutMachine("m-1", CheckOutOptions.defaults().withTtl(3600));

    RecordedRequest request = server.takeRequest();
    assertThat(request.getUrl().queryParameter("ttl")).isEqualTo("3600");
    assertThat(request.getUrl().queryParameter("encrypt")).isEqualTo("true");
  }

  @Test
  void generateOfflineProofReturnsProofV2WhenTheServerSendsIt() throws Exception {
    enqueue("{\"data\":{\"id\":\"m-1\",\"type\":\"machines\",\"attributes\":{}},"
        + "\"meta\":{\"proof\":\"v1x0.abc\",\"proof_v2\":\"v2.aaa.bbb\"}}");
    enqueue("{\"data\":{\"id\":\"m-1\",\"type\":\"machines\",\"attributes\":{}},"
        + "\"meta\":{\"proof\":\"v1x0.abc\"}}");

    OfflineProofResult withV2 =
        builder().build().generateOfflineProof("m-1", Collections.emptyMap());
    OfflineProofResult old = builder().build().generateOfflineProof("m-1", null);

    assertThat(withV2.proofV2()).isEqualTo("v2.aaa.bbb");
    assertThat(withV2.proof()).isEqualTo("v1x0.abc");
    assertThat(old.proofV2()).isNull();
  }

  // ------------------------------------------------------------- new 422 server codes

  @ParameterizedTest
  @ValueSource(strings = {"ENCRYPTION_REQUIRED", "LICENSE_SUSPENDED", "LICENSE_EXPIRED"})
  void theNewCheckoutRefusalsParseIntoTypedErrors(String code) {
    enqueueError(422, code);

    Class<?> expected;
    switch (code) {
      case "ENCRYPTION_REQUIRED":
        expected = TamgaApiException.EncryptionRequiredException.class;
        break;
      case "LICENSE_SUSPENDED":
        expected = TamgaApiException.LicenseSuspendedException.class;
        break;
      default:
        expected = TamgaApiException.LicenseExpiredException.class;
    }
    assertThatThrownBy(() -> builder().build().checkOutLicense("lic-1", null))
        .isInstanceOf(expected)
        .satisfies(e -> assertThat(((TamgaApiException) e).code()).isEqualTo(code));
  }
}
