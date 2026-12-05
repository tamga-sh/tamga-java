package sh.tamga.sdk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Collections;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.MachineFile;
import sh.tamga.sdk.model.FingerprintStrength;
import sh.tamga.sdk.model.LicenseScheme;
import sh.tamga.sdk.model.Machine;
import sh.tamga.sdk.model.MachineListOptions;
import sh.tamga.sdk.model.OffsetPage;
import sh.tamga.sdk.model.Policy;
import sh.tamga.sdk.support.CheckoutFixture;

/**
 * The server's fingerprint provenance (tamga-api 0.5.2): the four read-only machine attributes, the
 * policy minimum and the {@code filter[fingerprint_strength]} list filter.
 *
 * <p>The shapes are what the server's serializers emit, plus the two an SDK must keep decoding: a
 * response from a server that predates the attributes, and a level it does not know yet.
 */
class FingerprintProvenanceTest {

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

  private static String machine(String provenance) {
    return "{\"id\":\"mach-1\",\"type\":\"machines\",\"attributes\":{\"fingerprint\":\"fp-1\","
        + "\"heartbeat_status\":\"ALIVE\"" + (provenance.isEmpty() ? "" : "," + provenance)
        + "}}";
  }

  private static String provenance(String scheme, String source, String strength,
      boolean below) {
    return "\"fingerprint_scheme\":" + scheme + ",\"fingerprint_source\":" + source
        + ",\"fingerprint_strength\":" + strength + ",\"fingerprint_below_minimum\":" + below;
  }

  private Machine getMachineWith(String provenance) throws Exception {
    enqueueJson("{\"data\":" + machine(provenance) + "}");
    return client.getMachine("mach-1");
  }

  private Policy getPolicyWith(String attributes) throws Exception {
    enqueueJson("{\"data\":{\"id\":\"pol-1\",\"type\":\"policies\",\"attributes\":{"
        + "\"name\":\"Default\"" + (attributes.isEmpty() ? "" : "," + attributes) + "}}}");
    return client.getPolicy("pol-1");
  }

  // --------------------------------------------------------------- machine

  @Test
  void machineCarriesTheServersProvenanceAttributes() throws Exception {
    Machine machine = getMachineWith(
        provenance("\"tamga-hw-v1\"", "\"permanent-mac\"", "\"HARDWARE_WEAK\"", true));

    assertThat(machine.fingerprintScheme()).isEqualTo("tamga-hw-v1");
    assertThat(machine.fingerprintSource()).isEqualTo("permanent-mac");
    assertThat(machine.fingerprintStrength()).isEqualTo(FingerprintStrength.HARDWARE_WEAK);
    assertThat(machine.fingerprintBelowMinimum()).isTrue();
  }

  @Test
  void everyStrengthLevelTheServerStoresDecodesToItsOwnConstant() throws Exception {
    Object[][] levels = {
        {"HARDWARE", FingerprintStrength.HARDWARE},
        {"HARDWARE_WEAK", FingerprintStrength.HARDWARE_WEAK},
        {"OS_INSTALL", FingerprintStrength.OS_INSTALL},
        {"CUSTOM", FingerprintStrength.CUSTOM},
        {"UNREPORTED", FingerprintStrength.UNREPORTED},
    };
    for (Object[] level : levels) {
      Machine machine = getMachineWith(
          provenance("null", "null", "\"" + level[0] + "\"", false));

      assertThat(machine.fingerprintStrength()).as((String) level[0]).isEqualTo(level[1]);
      assertThat(machine.fingerprintStrength().wireValue()).isEqualTo(level[0]);
      assertThat(machine.fingerprintStrength().isKnown()).isTrue();
    }
  }

  @Test
  void responseFromAnOlderServerReadsAsUnreported() throws Exception {
    Machine machine = getMachineWith("");

    assertThat(machine.fingerprintScheme()).isNull();
    assertThat(machine.fingerprintSource()).isNull();
    assertThat(machine.fingerprintStrength()).isEqualTo(FingerprintStrength.UNREPORTED);
    assertThat(machine.fingerprintBelowMinimum()).isFalse();
  }

  @Test
  void jsonNullStrengthReadsAsUnreportedToo() throws Exception {
    Machine machine = getMachineWith(provenance("null", "null", "null", false));

    assertThat(machine.fingerprintStrength()).isEqualTo(FingerprintStrength.UNREPORTED);
  }

  @Test
  void levelTheServerAddsLaterKeepsItsStringAndDoesNotBreakTheMachine() throws Exception {
    Machine machine = getMachineWith(provenance("\"tamga-hw-v2\"", "\"tpm-key\"",
        "\"HARDWARE_ATTESTED\"", false));

    assertThat(machine.fingerprintStrength().isKnown()).isFalse();
    assertThat(machine.fingerprintStrength().wireValue()).isEqualTo("HARDWARE_ATTESTED");
    assertThat(machine.fingerprintStrength())
        .isEqualTo(FingerprintStrength.of("HARDWARE_ATTESTED"))
        .isNotEqualTo(FingerprintStrength.HARDWARE)
        .isNotEqualTo(FingerprintStrength.UNREPORTED);
    // The machine is still a whole, usable resource.
    assertThat(machine.fingerprint()).isEqualTo("fp-1");
    assertThat(machine.fingerprintSource()).isEqualTo("tpm-key");
  }

  @Test
  void machinesDifferingOnlyInTheirRatingAreNotEqual() throws Exception {
    Machine weak = getMachineWith(provenance("null", "null", "\"HARDWARE_WEAK\"", false));
    Machine strong = getMachineWith(provenance("null", "null", "\"HARDWARE\"", false));
    Machine strongAgain = getMachineWith(provenance("null", "null", "\"HARDWARE\"", false));

    assertThat(weak).isNotEqualTo(strong);
    assertThat(strong).isEqualTo(strongAgain).hasSameHashCodeAs(strongAgain);
  }

  @Test
  void strengthConstantsAreTheOnlyKnownInstancesAndNullIsRefused() {
    assertThat(FingerprintStrength.of("CUSTOM")).isSameAs(FingerprintStrength.CUSTOM);
    assertThat(FingerprintStrength.of("custom").isKnown()).isFalse();
    assertThat(FingerprintStrength.of("custom").wireValue()).isEqualTo("custom");
    assertThat(FingerprintStrength.of("X")).hasToString("X");
    assertThatThrownBy(() -> FingerprintStrength.of(null))
        .isInstanceOf(NullPointerException.class);
  }

  @Test
  void machinesDifferingInAnyProvenanceAttributeAreNotEqual() throws Exception {
    String base = provenance("\"tamga-hw-v1\"", "\"boot-disk-serial\"", "\"HARDWARE\"", false);
    Machine machine = getMachineWith(base);

    assertThat(getMachineWith(base)).isEqualTo(machine);
    assertThat(getMachineWith(provenance("\"custom\"", "\"boot-disk-serial\"",
        "\"HARDWARE\"", false))).isNotEqualTo(machine);
    assertThat(getMachineWith(provenance("\"tamga-hw-v1\"", "\"permanent-mac\"",
        "\"HARDWARE\"", false))).isNotEqualTo(machine);
    assertThat(getMachineWith(provenance("\"tamga-hw-v1\"", "\"boot-disk-serial\"",
        "\"HARDWARE\"", true))).isNotEqualTo(machine);
  }

  @Test
  void strengthEqualityIsByWireValueAndIsKnownCoversEveryConstant() {
    FingerprintStrength future = FingerprintStrength.of("FUTURE");

    assertThat(future).isEqualTo(future).isEqualTo(FingerprintStrength.of("FUTURE"))
        .hasSameHashCodeAs(FingerprintStrength.of("FUTURE"))
        .isNotEqualTo(null)
        .isNotEqualTo("FUTURE");
    for (FingerprintStrength known : Arrays.asList(FingerprintStrength.HARDWARE,
        FingerprintStrength.HARDWARE_WEAK, FingerprintStrength.OS_INSTALL,
        FingerprintStrength.CUSTOM, FingerprintStrength.UNREPORTED)) {
      assertThat(known.isKnown()).as(known.wireValue()).isTrue();
      assertThat(FingerprintStrength.of(known.wireValue())).isSameAs(known);
    }
    assertThat(future.isKnown()).isFalse();
  }

  @Test
  void aNullEntryInTheStrengthListIsSkippedRatherThanSentOrThrown() throws Exception {
    enqueueJson("{\"data\":[]}");

    client.listMachines(MachineListOptions.defaults().fingerprintStrengths(
        Arrays.asList(null, FingerprintStrength.CUSTOM)));

    assertThat(server.takeRequest().getTarget())
        .contains("filter%5Bfingerprint_strength%5D=CUSTOM")
        .doesNotContain("null");
  }

  // ---------------------------------------------------------------- policy

  @Test
  void policyReportsItsFingerprintMinimumOrNull() throws Exception {
    assertThat(getPolicyWith("").fingerprintMinStrength()).isNull();
    assertThat(getPolicyWith("\"fingerprint_min_strength\":null").fingerprintMinStrength())
        .isNull();
    assertThat(getPolicyWith("\"fingerprint_min_strength\":\"HARDWARE\"")
        .fingerprintMinStrength()).isEqualTo(FingerprintStrength.HARDWARE);
    assertThat(getPolicyWith("\"fingerprint_min_strength\":\"OS_INSTALL\"")
        .fingerprintMinStrength()).isEqualTo(FingerprintStrength.OS_INSTALL);

    FingerprintStrength unknown = getPolicyWith("\"fingerprint_min_strength\":\"SOMETHING_NEW\"")
        .fingerprintMinStrength();
    assertThat(unknown.isKnown()).isFalse();
    assertThat(unknown.wireValue()).isEqualTo("SOMETHING_NEW");
  }

  // ----------------------------------------------------------- list filter

  @Test
  void listFilterIsSentAsOneCommaSeparatedValue() throws Exception {
    enqueueJson("{\"data\":[" + machine(
        provenance("null", "null", "\"OS_INSTALL\"", true)) + "],\"meta\":{\"page\":"
        + "{\"number\":1,\"size\":100,\"total\":1,\"totalPages\":1}}}");

    OffsetPage<Machine> page = client.listMachines(MachineListOptions.defaults()
        .fingerprintStrengths(Arrays.asList(FingerprintStrength.HARDWARE_WEAK,
            FingerprintStrength.OS_INSTALL, FingerprintStrength.UNREPORTED)));

    String target = server.takeRequest().getTarget();
    assertThat(target)
        .contains("filter%5Bfingerprint_strength%5D=HARDWARE_WEAK%2COS_INSTALL%2CUNREPORTED");
    assertThat(target.split("filter%5Bfingerprint_strength%5D", -1)).hasSize(2);
    assertThat(page.items()).hasSize(1);
    assertThat(page.items().get(0).fingerprintStrength())
        .isEqualTo(FingerprintStrength.OS_INSTALL);
  }

  @Test
  void emptyOrNullListSendsNoFilterParameter() throws Exception {
    enqueueJson("{\"data\":[]}");
    enqueueJson("{\"data\":[]}");

    client.listMachines(MachineListOptions.defaults()
        .fingerprintStrengths(Collections.<FingerprintStrength>emptyList()));
    client.listMachines(MachineListOptions.defaults().fingerprintStrengths(null));

    assertThat(server.takeRequest().getTarget()).doesNotContain("fingerprint_strength");
    assertThat(server.takeRequest().getTarget()).doesNotContain("fingerprint_strength");
  }

  @Test
  void unknownLevelIsSentVerbatimAndTheFilterSurvivesTheOtherOptions() throws Exception {
    enqueueJson("{\"data\":[]}");

    client.listMachines(MachineListOptions.defaults().licenseId("lic-1")
        .fingerprintStrengths(Arrays.asList(FingerprintStrength.of("FUTURE_LEVEL")))
        .page(2).size(50).sort("name").descending(true));

    assertThat(server.takeRequest().getTarget())
        .contains("filter%5Bfingerprint_strength%5D=FUTURE_LEVEL")
        .contains("filter%5Blicense%5D=lic-1")
        .contains("page%5Bnumber%5D=2")
        .contains("sort=-name");
  }

  // ------------------------------------------------------ signed .machine

  private static Machine verifiedMachine(byte[] payload) {
    Ed25519PrivateKeyParameters key = new Ed25519PrivateKeyParameters(new SecureRandom());
    String enc = CheckoutFixture.plainEnc(payload);
    String sig = CheckoutFixture.ed25519Sign(enc, key);
    String pem = CheckoutFixture.wrapMachinePem(enc, sig, "base64+ed25519+v2");
    return MachineFile.parse(pem).verifyAndDecrypt(LicenseScheme.ED25519_SIGN,
        key.generatePublicKey().getEncoded(), "unused-for-plain", "fp-signed");
  }

  @Test
  void signedMachineFileCarriesTheProvenanceTheServerSignedIntoIt() {
    String base = new String(CheckoutFixture.machinePayloadJson("fp-signed"),
        StandardCharsets.UTF_8);
    String withProvenance = base.replace("\"attributes\":{", "\"attributes\":{"
        + provenance("\"tamga-hw-v1\"", "\"boot-disk-serial\"", "\"HARDWARE\"", false) + ",");

    Machine machine = verifiedMachine(withProvenance.getBytes(StandardCharsets.UTF_8));

    assertThat(machine.fingerprintScheme()).isEqualTo("tamga-hw-v1");
    assertThat(machine.fingerprintSource()).isEqualTo("boot-disk-serial");
    assertThat(machine.fingerprintStrength()).isEqualTo(FingerprintStrength.HARDWARE);
    assertThat(machine.fingerprintBelowMinimum()).isFalse();
  }

  @Test
  void machineFileIssuedBeforeProvenanceStillVerifiesAndReadsUnreported() {
    Machine machine = verifiedMachine(CheckoutFixture.machinePayloadJson("fp-signed"));

    assertThat(machine.fingerprintScheme()).isNull();
    assertThat(machine.fingerprintSource()).isNull();
    assertThat(machine.fingerprintStrength()).isEqualTo(FingerprintStrength.UNREPORTED);
    assertThat(machine.fingerprintBelowMinimum()).isFalse();
  }
}
