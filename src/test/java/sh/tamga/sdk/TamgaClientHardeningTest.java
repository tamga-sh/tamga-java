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
import sh.tamga.sdk.error.TamgaActivationRollbackFailedException;
import sh.tamga.sdk.error.TamgaApiException;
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
  void replyWithoutProductIdUnderProductScopeIsMismatch() throws Exception {
    // Fail closed: "the reply does not say" is what an old server or a stripped reply looks like.
    enqueue("{\"data\":{\"id\":\"lic-1\",\"type\":\"licenses\",\"attributes\":{\"key\":\"K\"}},"
        + "\"meta\":{\"ts\":\"2026-08-20T10:00:00Z\",\"valid\":true,\"detail\":\"d\","
        + "\"code\":\"VALID\"}}");

    ValidationResult result = builder().productId(PRODUCT).build().validateByKey("KEY-1");

    assertThat(result.valid()).isFalse();
    assertThat(result.meta().code()).isEqualTo(ValidationCode.PRODUCT_SCOPE_MISMATCH);
  }

  @Test
  void replyWithoutPolicyIdUnderPolicyScopeIsMismatch() throws Exception {
    enqueue("{\"data\":{\"id\":\"lic-1\",\"type\":\"licenses\",\"attributes\":{\"key\":\"K\"}},"
        + "\"meta\":{\"ts\":\"2026-08-20T10:00:00Z\",\"valid\":true,\"detail\":\"d\","
        + "\"code\":\"VALID\"}}");

    ValidationResult result = builder().build().validateById("lic-1",
        ValidateOptions.defaults().withScope(Scope.none().withPolicy(POLICY)));

    assertThat(result.meta().code()).isEqualTo(ValidationCode.POLICY_SCOPE_MISMATCH);
  }

  @Test
  void errorReplyIsNotRelabelledByTheScopeAssertion() throws Exception {
    enqueueError(401, "LICENSE_SUSPENDED");

    assertThatThrownBy(() -> builder().productId(PRODUCT).build().validateByKey("KEY-1"))
        .isInstanceOf(TamgaApiException.LicenseSuspendedException.class);
  }

  @Test
  void quickValidateIsNotProductBoundAndSendsNoScope() throws Exception {
    enqueue("{\"ts\":\"2026-08-20T10:00:00Z\",\"valid\":true,\"detail\":\"d\","
        + "\"code\":\"VALID\"}");

    assertThat(builder().productId(PRODUCT).build().quickValidate("lic-1").valid()).isTrue();

    RecordedRequest request = server.takeRequest();
    assertThat(request.getMethod()).isEqualTo("GET");
    assertThat(request.getBody() == null || request.getBody().size() == 0).isTrue();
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
        .isInstanceOf(TamgaActivationRollbackFailedException.class)
        .satisfies(e -> {
          TamgaActivationRollbackFailedException failed =
              (TamgaActivationRollbackFailedException) e;
          assertThat(failed.errorCode()).isEqualTo("ACTIVATION_ROLLBACK_FAILED");
          assertThat(failed.code()).isEqualTo(ValidationCode.SUSPENDED);
          assertThat(failed.detail()).isEqualTo("d");
          assertThat(failed.rollbackFailure())
              .isInstanceOf(TamgaApiException.InternalServerErrorException.class);
          assertThat(failed.getCause()).isSameAs(failed.rollbackFailure());
          assertThat(failed.machine().id()).isEqualTo("mach-1");
          assertThat(failed.validationMeta().code()).isEqualTo(ValidationCode.SUSPENDED);
          assertThat(failed.getMessage()).contains("could NOT be removed").contains("mach-1");
        });
  }

  @Test
  void failedRollbackOfAnOverLimitVerdictCarriesTheLimitCodeToo() throws Exception {
    enqueue(machineBody());
    enqueue(validation(PRODUCT, "TOO_MANY_MACHINES", false));
    enqueueError(500, "INTERNAL_SERVER_ERROR");

    assertThatThrownBy(() -> builder().build()
        .activateMachine(CreateMachineOptions.of("fp-1", "lic-1"), null))
        .isInstanceOf(TamgaActivationRollbackFailedException.class)
        .satisfies(e -> assertThat(((TamgaActivationRollbackFailedException) e).code())
            .isEqualTo(ValidationCode.TOO_MANY_MACHINES));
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
  private static final String VECTOR_ACCOUNT = "01936f3e-0000-7000-8000-00000000a001";
  private static final String VECTOR_LICENSE = "01936f3e-0000-7000-8000-00000000b001";
  private static final String VECTOR_FINGERPRINT =
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

  private TamgaClient signingClient(JsonNode vector, boolean require) {
    String nonce = vector.get("request").get("headers").get("Tamga-Accept-Signature").asText()
        .replaceAll(".*nonce=\"([^\"]+)\".*", "$1");
    return TamgaClient.builder(VECTOR_ACCOUNT)
        .host(server.url("/").toString()).auth(AuthTransport.licenseKey("lic-abc"))
        .productId(SIGNING.get("expected_product_id").asText())
        .responseSigning(SigningKeySet.ofPublicKeys(SIGNING.get("public_key_b64").asText()),
            require)
        .nonceSource(() -> nonce).build();
  }

  /** Serves the vector's wire body: the {@code meta.signed} envelope, with no signature header. */
  private void enqueueSigned(JsonNode vector) {
    JsonNode response = vector.get("response");
    server.enqueue(new MockResponse.Builder().code(response.get("status").asInt())
        .addHeader("Content-Type", "application/vnd.api+json")
        .body(response.get("envelope").asText())
        .build());
  }

  /** Makes the call the vector describes, with the scope its request body carries. */
  private Object callLikeTheVector(TamgaClient client, JsonNode vector) {
    JsonNode request = vector.get("request");
    String path = request.get("path").asText();
    Scope scope = Scope.none().withProduct(SIGNING.get("expected_product_id").asText())
        .withFingerprint(VECTOR_FINGERPRINT);
    if ("GET".equals(request.get("method").asText())) {
      return client.quickValidate(VECTOR_LICENSE);
    }
    if (path.endsWith("/validate-key")) {
      return client.validateByKey("TAMGA-VECTOR-KEY-0001", scope);
    }
    return client.validateById(VECTOR_LICENSE, ValidateOptions.defaults().withScope(scope));
  }

  @Test
  void everyVectorCaseGivesTheExpectedOutcomeThroughTheClient() throws Exception {
    assertThat(SIGNING.get("cases")).hasSize(11);
    for (JsonNode vector : SIGNING.get("cases")) {
      String name = vector.get("name").asText();
      JsonNode outcome = vector.get("outcome");
      enqueueSigned(vector);
      TamgaClient client = signingClient(vector, true);

      if ("OK".equals(outcome.get("verification").asText())) {
        Object result = callLikeTheVector(client, vector);
        if (outcome.get("client_scope_assertion").isNull()) {
          boolean valid = result instanceof ValidationResult
              ? ((ValidationResult) result).valid()
              : ((sh.tamga.sdk.model.ValidationMeta) result).valid();
          assertThat(valid).describedAs(name).isTrue();
        } else {
          ValidationResult flagged = (ValidationResult) result;
          assertThat(flagged.valid()).describedAs(name).isFalse();
          assertThat(flagged.meta().code().name()).describedAs(name)
              .isEqualTo(outcome.get("client_scope_assertion").asText());
        }
      } else {
        assertThatThrownBy(() -> callLikeTheVector(client, vector)).describedAs(name)
            .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
      }

      RecordedRequest request = server.takeRequest();
      assertThat(request.getHeaders().get("Tamga-Accept-Signature")).describedAs(name)
          .isEqualTo(vector.get("request").get("headers").get("Tamga-Accept-Signature").asText());
    }
  }

  @Test
  void theClientSendsTheVectorRequestBodyByteForByte() throws Exception {
    for (String name : new String[] {"valid_validate_key_with_body",
        "valid_validate_by_id_with_body", "valid_quick_validate_no_body_flat_reply"}) {
      JsonNode vector = null;
      for (JsonNode candidate : SIGNING.get("cases")) {
        if (name.equals(candidate.get("name").asText())) {
          vector = candidate;
        }
      }
      enqueueSigned(vector);

      callLikeTheVector(signingClient(vector, true), vector);

      RecordedRequest request = server.takeRequest();
      JsonNode expectedBody = vector.get("request").get("body");
      if (expectedBody.isNull()) {
        assertThat(request.getBody() == null || request.getBody().size() == 0).describedAs(name)
            .isTrue();
      } else {
        assertThat(java.util.Objects.requireNonNull(request.getBody()).utf8()).describedAs(name)
            .isEqualTo(expectedBody.asText());
      }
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
    assertThat(first).startsWith("algorithm=\"ml-dsa-87\"; nonce=\"");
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
  void generateOfflineProofReturnsTheV3ProofFromMetaProof() throws Exception {
    enqueue("{\"data\":{\"id\":\"m-1\",\"type\":\"machines\",\"attributes\":{}},"
        + "\"meta\":{\"proof\":\"v3.aaa.bbb\"}}");

    OfflineProofResult result =
        builder().build().generateOfflineProof("m-1", Collections.emptyMap());

    assertThat(result.proof()).isEqualTo("v3.aaa.bbb");
  }

  /** {@code proof_v2} is gone from the server; a stale field must never be read as the proof. */
  @Test
  void legacyProofV2FieldIsNeverReadAsTheProof() throws Exception {
    enqueue("{\"data\":{\"id\":\"m-1\",\"type\":\"machines\",\"attributes\":{}},"
        + "\"meta\":{\"proof_v2\":\"v2.aaa.bbb\"}}");

    OfflineProofResult result = builder().build().generateOfflineProof("m-1", null);

    assertThat(result.proof()).isNull();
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

  @Test
  void builderRefusesAnEmptyResponseSigningKeySetArgumentAndAcceptsCustomHttpClient() {
    assertThatThrownBy(() -> builder().responseSigning(null, true))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(builder().httpClient(new okhttp3.OkHttpClient()).build().toString())
        .contains("acct-123");
  }

  @Test
  void validationWithNoOptionsAndPinStillAssertsTheProduct() throws Exception {
    enqueue(validation(OTHER_PRODUCT, "VALID", true));

    ValidationResult result = builder().productId(PRODUCT).build().validateById("lic-1", null);

    assertThat(result.meta().code()).isEqualTo(ValidationCode.PRODUCT_SCOPE_MISMATCH);
    assertThat(body(server.takeRequest()).get("meta").get("scope").get("product").asText())
        .isEqualTo(PRODUCT);
  }

  @Test
  void anUnpinnedUnscopedValidationIsNeverRelabelled() throws Exception {
    enqueue(validation(OTHER_PRODUCT, "VALID", true));
    enqueue(validation(OTHER_PRODUCT, "VALID", true));

    TamgaClient client = builder().build();

    assertThat(client.validateByKey("K", Scope.none()).valid()).isTrue();
    assertThat(client.validateById("lic-1", ValidateOptions.defaults()
        .withScope(Scope.none().withUser("u"))).valid()).isTrue();
    assertThat(body(server.takeRequest()).has("scope")).isFalse();
  }

  @Test
  void builderDescribesAnUnparseableHostAndAnOtpWithoutLeakingIt() {
    TamgaClient.Builder invalid = TamgaClient.builder("acct-1").host("http://[bad")
        .auth(AuthTransport.licenseKey("k")).otp("123456");

    assertThat(invalid.toString()).contains("<invalid>").contains("otp=***")
        .doesNotContain("123456");
  }

  @Test
  void customAuthTransportIsNotTreatedAsLicenseKey() throws Exception {
    server.enqueue(new MockResponse.Builder().code(200).body("PEM").build());
    AuthTransport custom = (url, request) -> request.header("Authorization", "Custom x");

    builder().auth(custom).build().checkOutLicense("lic-1", null);

    assertThat(server.takeRequest().getUrl().queryParameter("encrypt")).isEqualTo("false");
  }

  @Test
  void proofResultWithoutMetaCarriesNoProofs() throws Exception {
    enqueue("{\"data\":{\"id\":\"m-1\",\"type\":\"machines\",\"attributes\":{}}}");

    OfflineProofResult result = builder().build().generateOfflineProof("m-1", null);

    assertThat(result.proof()).isNull();
  }

  @Test
  void explicitNullProofIsNoProofRatherThanTheTextNull() throws Exception {
    enqueue("{\"data\":{\"id\":\"m-1\",\"type\":\"machines\",\"attributes\":{}},"
        + "\"meta\":{\"proof\":null}}");

    OfflineProofResult result = builder().build().generateOfflineProof("m-1", null);

    assertThat(result.proof()).isNull();
  }

  @Test
  void activationWhoseValidationReplyCarriesNoVerdictIsRefused() throws Exception {
    enqueue(machineBody());
    enqueue("{\"data\":{\"id\":\"lic-1\",\"type\":\"licenses\",\"attributes\":{}}}");
    server.enqueue(new MockResponse.Builder().code(204).build());

    assertThatThrownBy(() -> builder().build()
        .activateMachine(CreateMachineOptions.of("fp-1", "lic-1"), null))
        .isInstanceOf(TamgaActivationRejectedException.class)
        .satisfies(e -> assertThat(((TamgaActivationRejectedException) e).code())
            .isEqualTo(ValidationCode.UNKNOWN));
    assertThat(server.getRequestCount()).isEqualTo(3);
  }

  // ------------------------------------------------------------- server error mapping (section E)

  /**
   * The signed bytes travel inside the body as base64, so a transport-level content-coding no
   * longer changes what the digest covers: a gzip-compressed signed reply verifies.
   */
  @Test
  void compressedSignedReplyStillVerifies() throws Exception {
    JsonNode vector = SIGNING.get("cases").get(0);
    okio.Buffer gzipped = new okio.Buffer();
    try (okio.BufferedSink sink = okio.Okio.buffer(new okio.GzipSink(gzipped))) {
      sink.writeUtf8(vector.get("response").get("envelope").asText());
    }
    server.enqueue(new MockResponse.Builder().code(200)
        .addHeader("Content-Type", "application/vnd.api+json")
        .addHeader("Content-Encoding", "gzip")
        .body(gzipped)
        .build());

    Object result = callLikeTheVector(signingClient(vector, true), vector);

    assertThat(((ValidationResult) result).valid()).isTrue();
  }

  /** An envelope that fails is an error even when signatures are not required: never passed on. */
  @Test
  void forgedEnvelopeIsRejectedEvenWhenSignaturesAreOptional() throws Exception {
    JsonNode vector = null;
    for (JsonNode candidate : SIGNING.get("cases")) {
      if ("tampered_body_valid_flipped".equals(candidate.get("name").asText())) {
        vector = candidate;
      }
    }
    enqueueSigned(vector);
    JsonNode tampered = vector;

    assertThatThrownBy(() -> callLikeTheVector(signingClient(tampered, false), tampered))
        .isInstanceOf(TamgaResponseSignatureException.InvalidException.class);
  }

  @Test
  void bodyInvalidIs422KeyedOnItsCodeNotOnStatus() throws Exception {
    enqueueError(422, "BODY_INVALID");

    TamgaClient client = builder().build();
    assertThatThrownBy(() -> client.validateByKey("K", Scope.none().withProduct(PRODUCT)))
        .isInstanceOf(TamgaApiException.class)
        .satisfies(e -> {
          TamgaApiException api = (TamgaApiException) e;
          assertThat(api.code()).isEqualTo("BODY_INVALID");
          assertThat(api.httpStatus()).isEqualTo(422);
        });
  }

  @ParameterizedTest
  @ValueSource(ints = {401, 422})
  void suspendedAndExpiredLicensesMapToTheSameTypedErrorAtBothStatuses(int status) {
    enqueueError(status, "LICENSE_SUSPENDED");
    enqueueError(status, "LICENSE_EXPIRED");
    TamgaClient client = builder().build();

    assertThatThrownBy(() -> client.validateByKey("K"))
        .isInstanceOf(TamgaApiException.LicenseSuspendedException.class)
        .satisfies(e -> assertThat(((TamgaApiException) e).httpStatus()).isEqualTo(status));
    assertThatThrownBy(() -> client.validateByKey("K"))
        .isInstanceOf(TamgaApiException.LicenseExpiredException.class)
        .satisfies(e -> assertThat(((TamgaApiException) e).httpStatus()).isEqualTo(status));
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void missingSigningKeyIsTypedErrorEvenWhenSignedResponsesAreNotRequired(boolean require)
      throws Exception {
    enqueueError(422, "SIGNING_KEY_MISSING");
    TamgaClient client = builder().responseSigning(
        SigningKeySet.ofPublicKeys(SIGNING.get("public_key_b64").asText()), require).build();

    // The server never answers unsigned in this case, and the client must not downgrade to an
    // unverified verdict: a typed error, whatever `require` says.
    assertThatThrownBy(() -> client.validateByKey("K"))
        .isInstanceOf(TamgaApiException.SigningKeyMissingException.class);
    assertThat(server.takeRequest().getHeaders().get("Tamga-Accept-Signature")).isNotNull();
  }
}
