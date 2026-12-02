package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.AuthTransport;
import sh.tamga.sdk.TamgaClient;
import sh.tamga.sdk.model.CreateMachineOptions;

/** A detected fingerprint through the machine options and the client's activation. */
class ActivationFingerprintTest {

  private static final String NS = "0b9d2f3e-5c61-4a7e-9d84-2f1c7a6b3e90";

  private MockWebServer server;
  private TamgaClient client;
  private HardwareFingerprint detected;

  @BeforeEach
  void setUp() throws IOException {
    server = new MockWebServer();
    server.start();
    client = TamgaClient.builder(NS).host(server.url("/").toString())
        .auth(AuthTransport.licenseKey("lic-abc")).build();
    detected = Detector.create(NS, Platform.LINUX,
        source -> ReadResult.ofValue("S3Z9NB0K123456A")).sources(Source.BOOT_DISK_SERIAL)
        .detect();
  }

  @AfterEach
  void tearDown() throws IOException {
    server.close();
  }

  private static void consume(Object value) {
    assertThat(value).isNotNull();
  }

  private void enqueue(String body) {
    server.enqueue(new MockResponse.Builder().code(200)
        .addHeader("Content-Type", "application/vnd.api+json").body(body).build());
  }

  @Test
  void activatingWithDetectedFingerprintSendsItsSchemeSourceAndStrength() throws Exception {
    enqueue("{\"data\":{\"id\":\"mach-1\",\"type\":\"machines\",\"attributes\":"
        + "{\"fingerprint\":\"x\",\"heartbeat_status\":\"ALIVE\"}}}");
    enqueue("{\"data\":{\"id\":\"lic-1\",\"type\":\"licenses\",\"attributes\":{\"key\":\"K\","
        + "\"status\":\"ACTIVE\",\"suspended\":false}},\"meta\":{\"ts\":\"2026-08-20T10:00:00Z\","
        + "\"valid\":true,\"detail\":\"d\",\"code\":\"VALID\"}}");

    client.activateMachine(detected, "lic-1", null);

    String body = Objects.requireNonNull(
        Objects.requireNonNull(server.takeRequest()).getBody()).utf8();
    assertThat(body).contains("\"fingerprint\":\"" + detected.value() + "\"")
        .contains("\"metadata\":{\"fingerprint\":{\"scheme\":\"tamga-hw-v1\","
            + "\"source\":\"boot-disk-serial\",\"strength\":\"hardware\"}}");
  }

  @Test
  void optionsFromDetectedFingerprintKeepItThroughEveryCopy() {
    CreateMachineOptions options = CreateMachineOptions.of(detected, "lic-1").withName("n")
        .withIp("10.0.0.1").withHostname("h").withPlatform("linux").withCores(2).withMemory(1L)
        .withDisk(2L).withMetadata(Collections.singletonMap("tier", "pro"));

    assertThat(options.fingerprint()).isEqualTo(detected.value());
    assertThat(options.describedForActivation()).isSameAs(options);
    assertThat(options.toRequestBody().toString()).contains("tier=pro").contains("tamga-hw-v1");
  }

  @Test
  void reservedKeyIsRefusedForDetectedAndCustomOptionsAlike() {
    Map<String, Object> reserved = new LinkedHashMap<>();
    reserved.put("fingerprint", null);

    assertThatThrownBy(() -> consume(CreateMachineOptions.of(detected, "lic-1")
        .withMetadata(reserved).describedForActivation()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> consume(CreateMachineOptions.of("custom-fp", "lic-1")
        .withMetadata(reserved).describedForActivation()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> consume(CreateMachineOptions.of((HardwareFingerprint) null, "lic-1")))
        .isInstanceOf(NullPointerException.class);
  }

  @Test
  void rawStringOptionsBodyIsUnchangedUntilActivationDescribesIt() {
    CreateMachineOptions options = CreateMachineOptions.of("custom-fp", "lic-1");

    assertThat(options.toRequestBody().toString()).contains("metadata={}");
    assertThat(options.describedForActivation().toRequestBody().toString())
        .contains("scheme=custom");
  }

  @Test
  void theDescriptionIsBoundToTheOptionsNotWrittenIntoTheCallersMetadata() {
    Map<String, Object> mine = new LinkedHashMap<>();
    mine.put("tier", "pro");
    Map<String, Object> snapshot = new LinkedHashMap<>(mine);
    CreateMachineOptions options = CreateMachineOptions.of("custom-fp", "lic-1")
        .withMetadata(mine);

    CreateMachineOptions once = options.describedForActivation();
    CreateMachineOptions twice = once.describedForActivation();
    String body = twice.toRequestBody().toString();

    assertThat(mine).isEqualTo(snapshot);
    assertThat(twice).isSameAs(once);
    assertThat(body).contains("tier=pro").contains("scheme=custom");
    assertThat(body.indexOf("scheme=custom")).isEqualTo(body.lastIndexOf("scheme=custom"));
    // New metadata after the fact replaces the caller's keys, never the description.
    assertThat(once.withMetadata(Collections.singletonMap("other", "x")).toRequestBody()
        .toString()).contains("other=x").contains("scheme=custom").doesNotContain("tier");
    // The options hold their own copy: editing the original map later changes nothing.
    mine.put("late", "edit");
    assertThat(once.toRequestBody().toString()).doesNotContain("late");
    assertThat(options.toRequestBody().toString()).doesNotContain("scheme=custom");
  }

  @Test
  void mergingNeverMutatesTheCallersMap() {
    Map<String, Object> mine = new LinkedHashMap<>();
    mine.put("a", 1);
    Map<String, Object> snapshot = new LinkedHashMap<>(mine);

    Map<String, Object> merged = FingerprintMetadata.merge(detected, mine);
    merged.put("changed", true);

    assertThat(mine).isEqualTo(snapshot);
    assertThat(FingerprintMetadata.merge(null, mine)).containsKey("fingerprint");
    assertThat(mine).isEqualTo(snapshot);
  }

  @Test
  void theResultsAreValueObjects() {
    HardwareFingerprint same = Detector.create(NS, Platform.LINUX,
        source -> ReadResult.ofValue("S3Z9NB0K123456A")).sources(Source.BOOT_DISK_SERIAL)
        .detect();
    HardwareFingerprint other = Detector.create(NS, Platform.LINUX,
        source -> ReadResult.ofValue("OTHER")).sources(Source.BOOT_DISK_SERIAL).detect();

    assertThat(detected).isEqualTo(same).hasSameHashCodeAs(same).isNotEqualTo(other)
        .isNotEqualTo("x").isNotEqualTo(null);
    assertThat(detected.metadata()).containsKey("fingerprint");
    assertThat(detected.strength()).isEqualTo(Strength.HARDWARE);
  }
}
