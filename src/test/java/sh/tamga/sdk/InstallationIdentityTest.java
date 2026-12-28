package sh.tamga.sdk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import okio.ByteString;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import sh.tamga.sdk.error.TamgaInstallationIdentityException;
import sh.tamga.sdk.fingerprint.FingerprintMetadata;
import sh.tamga.sdk.model.CreateMachineOptions;
import sh.tamga.sdk.model.HeartbeatPing;
import sh.tamga.sdk.model.HeartbeatSequenceStatus;
import sh.tamga.sdk.model.TamgaJsonMapper;
import sh.tamga.sdk.offline.FileStateBackend;
import sh.tamga.sdk.offline.MemoryStateBackend;
import sh.tamga.sdk.offline.StateBackend;

/** The installation identity and the heartbeat sequence kept with it. */
class InstallationIdentityTest {

  private static final String ID = "2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00";

  private MockWebServer server;
  private TamgaClient client;

  @BeforeEach
  void setUp() throws IOException {
    server = new MockWebServer();
    server.start();
    client = TamgaClient.builder("acct-123")
        .host(server.url("/").toString())
        .auth(AuthTransport.licenseKey("k"))
        .maxRetries(0)
        .build();
  }

  @AfterEach
  void tearDown() {
    server.close();
  }

  private void enqueueMachine(String meta) {
    server.enqueue(new MockResponse.Builder()
        .code(200)
        .addHeader("Content-Type", "application/vnd.api+json")
        .body("{\"data\":{\"id\":\"mach-1\",\"type\":\"machines\",\"attributes\":"
            + "{\"fingerprint\":\"fp\"}}" + (meta == null ? "" : ",\"meta\":" + meta) + "}")
        .build());
  }

  private static String meta(String sequence, String status) {
    return "{\"sequence\":\"" + sequence + "\",\"sequence_status\":\"" + status + "\"}";
  }

  private String sentBody() throws InterruptedException {
    ByteString body = server.takeRequest().getBody();
    return java.util.Objects.requireNonNull(body, "request body").utf8();
  }

  private JsonNode sentMeta() throws Exception {
    return TamgaJsonMapper.instance().readTree(sentBody()).get("meta");
  }

  @Test
  void fingerprintMatchesTheSharedVector() {
    assertThat(InstallationIdentity.fingerprintOf(ID))
        .isEqualTo("2b573eac3c2c555872209a38c5f52d28c0d74ec4d040e8a855039484e0b4b186");
  }

  @Test
  void identityIsGeneratedOnceAndKept() {
    MemoryStateBackend storage = new MemoryStateBackend();

    InstallationIdentity first = InstallationIdentity.loadOrCreate(storage);
    InstallationIdentity second = InstallationIdentity.loadOrCreate(storage);

    assertThat(first.installationId())
        .matches("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}");
    assertThat(second.installationId()).isEqualTo(first.installationId());
    assertThat(second.fingerprint())
        .isEqualTo(InstallationIdentity.fingerprintOf(first.installationId()));
  }

  @Test
  void damagedRecordIsNeverOverwritten() {
    for (String damaged : new String[] {"", "junk", "[]", "{\"v\":2}",
        "{\"v\":1,\"installation_id\":\"nope\"}", "x".repeat(9000)}) {
      MemoryStateBackend storage = new MemoryStateBackend();
      storage.set(damaged.getBytes(StandardCharsets.UTF_8));

      assertThatThrownBy(() -> InstallationIdentity.loadOrCreate(storage))
          .isInstanceOf(TamgaInstallationIdentityException.class);
      assertThat(storage.snapshot()).isEqualTo(damaged.getBytes(StandardCharsets.UTF_8));
    }
  }

  @Test
  void storageFailureIsReported() {
    StateBackend broken = new StateBackend() {
      @Override
      public byte[] load() throws IOException {
        throw new IOException("unreadable");
      }

      @Override
      public void store(byte[] record) throws IOException {
        throw new IOException("read only");
      }
    };
    assertThatThrownBy(() -> InstallationIdentity.loadOrCreate(broken))
        .isInstanceOf(TamgaInstallationIdentityException.class);
  }

  @Test
  void fileStorageKeepsItsOwnFileBesideTheActivators(@TempDir Path dir) throws IOException {
    FileStateBackend.inDirectory(dir).store(new byte[] {9});

    InstallationIdentity identity =
        InstallationIdentity.loadOrCreate(FileStateBackend.forInstallationIdentity(dir));

    assertThat(InstallationIdentity.loadOrCreate(FileStateBackend.forInstallationIdentity(dir))
        .installationId()).isEqualTo(identity.installationId());
    assertThat(Files.readAllBytes(dir.resolve("offline-state-java-v1.bin"))).containsExactly(9);
    assertThat(dir.resolve("installation-identity-java-v1.bin")).exists();
    assertThat(dir.resolve("installation-identity.lock")).exists();
  }

  @Test
  void activationSendsTheProvenance() throws Exception {
    InstallationIdentity identity = InstallationIdentity.loadOrCreate(new MemoryStateBackend());
    enqueueMachine(null);

    client.createMachine(CreateMachineOptions.ofInstallation(identity, "lic-1").withName("pod"));

    JsonNode attributes = TamgaJsonMapper.instance().readTree(sentBody()).at("/data/attributes");
    assertThat(attributes.get("fingerprint").asText()).isEqualTo(identity.fingerprint());
    assertThat(attributes.at("/metadata/fingerprint/scheme").asText())
        .isEqualTo("tamga-install-v1");
    assertThat(attributes.at("/metadata/fingerprint/source").asText())
        .isEqualTo("installation-id");
    assertThat(attributes.at("/metadata/fingerprint").size()).isEqualTo(2);
  }

  @Test
  void activationKeepsTheProvenanceAndRefusesTheReservedKey() {
    InstallationIdentity identity = InstallationIdentity.loadOrCreate(new MemoryStateBackend());
    CreateMachineOptions options = CreateMachineOptions.ofInstallation(identity, "lic-1");

    assertThat(options.describedForActivation().toRequestBody().toString())
        .contains("tamga-install-v1").doesNotContain("custom");
    CreateMachineOptions reserved =
        options.withMetadata(java.util.Collections.singletonMap("fingerprint", "x"));
    assertThatThrownBy(reserved::describedForActivation)
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void sequenceStartsNullAndTheNewValueIsStoredBeforeTheCallReturns() throws Exception {
    MemoryStateBackend storage = new MemoryStateBackend();
    InstallationIdentity identity = InstallationIdentity.loadOrCreate(storage);
    enqueueMachine(meta("seq-1", "ENROLLED"));
    enqueueMachine(meta("seq-2", "OK"));

    HeartbeatPing first =
        client.pingHeartbeatWithSequence("mach-1", identity.heartbeatSequence());

    assertThat(first.sequenceStatus()).isEqualTo(HeartbeatSequenceStatus.ENROLLED);
    assertThat(new String(storage.snapshot(), StandardCharsets.UTF_8)).contains("seq-1");
    JsonNode sent = sentMeta();
    assertThat(sent.get("sequence").isNull()).isTrue();
    String boot = sent.get("boot").asText();
    assertThat(boot).matches("[A-Za-z0-9_-]{16,64}");

    // A restart reads the stored value back.
    InstallationIdentity restarted = InstallationIdentity.loadOrCreate(storage);
    client.pingHeartbeatWithSequence("mach-1", restarted.heartbeatSequence());

    JsonNode second = sentMeta();
    assertThat(second.get("sequence").asText()).isEqualTo("seq-1");
    assertThat(second.get("boot").asText()).isEqualTo(boot);
    assertThat(new String(storage.snapshot(), StandardCharsets.UTF_8))
        .contains("seq-2").doesNotContain(boot);
  }

  @Test
  void anotherMachineStartsItsOwnSequence() throws Exception {
    InstallationIdentity identity = InstallationIdentity.loadOrCreate(new MemoryStateBackend());
    enqueueMachine(meta("seq-1", "ENROLLED"));
    enqueueMachine(meta("seq-9", "ENROLLED"));

    client.pingHeartbeatWithSequence("mach-1", identity.heartbeatSequence());
    client.pingHeartbeatWithSequence("mach-2", identity.heartbeatSequence());

    sentMeta();
    assertThat(sentMeta().get("sequence").isNull()).isTrue();
  }

  @Test
  void serverWithoutSequencesGivesNoStatusAndKeepsTheStoredValue() throws Exception {
    MemoryStateBackend storage = new MemoryStateBackend();
    InstallationIdentity identity = InstallationIdentity.loadOrCreate(storage);
    byte[] before = storage.snapshot();
    enqueueMachine(null);

    assertThat(client.pingHeartbeatWithSequence("mach-1", identity.heartbeatSequence())
        .sequenceStatus()).isNull();
    assertThat(storage.snapshot()).isEqualTo(before);
  }

  @Test
  void replacedOrVanishedRecordIsAnError() {
    MemoryStateBackend storage = new MemoryStateBackend();
    InstallationIdentity identity = InstallationIdentity.loadOrCreate(storage);
    storage.set(null);
    assertThatThrownBy(
        () -> client.pingHeartbeatWithSequence("mach-1", identity.heartbeatSequence()))
        .isInstanceOf(TamgaInstallationIdentityException.class);

    InstallationIdentity.loadOrCreate(storage);
    assertThatThrownBy(
        () -> client.pingHeartbeatWithSequence("mach-1", identity.heartbeatSequence()))
        .isInstanceOf(TamgaInstallationIdentityException.class);
    assertThat(server.getRequestCount()).isZero();
  }

  @Test
  void pingWithoutSequenceSendsNoBody() throws Exception {
    enqueueMachine(null);

    client.pingHeartbeat("mach-1");

    ByteString body = server.takeRequest().getBody();
    assertThat(body == null || body.size() == 0).isTrue();
  }

  @Test
  void statusesDecodeAndUnknownOnesDoNotFail() {
    for (String wire : new String[] {"ENROLLED", "OK", "DUPLICATE", "REGRESSED", "UNKNOWN",
        "RESET"}) {
      assertThat(HeartbeatSequenceStatus.of(wire).name()).isEqualTo(wire);
    }
    assertThat(HeartbeatSequenceStatus.of("LATER"))
        .isEqualTo(HeartbeatSequenceStatus.UNRECOGNIZED);
  }

  @Test
  void schedulerSendsTheSequenceAndSurfacesVerdictsThatAreNotOk() {
    InstallationIdentity identity = InstallationIdentity.loadOrCreate(new MemoryStateBackend());
    final List<HeartbeatSequenceStatus> surfaced = new ArrayList<>();
    final HeartbeatScheduler scheduler = HeartbeatScheduler.builder(client, "mach-1")
        .sequence(identity.heartbeatSequence())
        .onSequenceNotOk((machine, status) -> {
          surfaced.add(status);
          throw new IllegalStateException("a throwing callback is ignored");
        })
        .build();
    enqueueMachine(meta("a", "OK"));
    enqueueMachine(meta("b", "REGRESSED"));
    enqueueMachine(null);

    scheduler.tick();
    scheduler.tick();
    scheduler.tick();

    assertThat(surfaced).containsExactly(HeartbeatSequenceStatus.REGRESSED);
    assertThat(server.getRequestCount()).isEqualTo(3);
  }

  @Test
  void environmentHeaderIsSentOnlyWhenConfigured() throws Exception {
    enqueueMachine(null);
    client.pingHeartbeat("mach-1");
    assertThat(server.takeRequest().getHeaders().get("Tamga-Environment")).isNull();

    TamgaClient staging = TamgaClient.builder("acct-123")
        .host(server.url("/").toString())
        .auth(AuthTransport.licenseKey("k"))
        .environment("staging")
        .build();
    enqueueMachine(null);
    staging.pingHeartbeat("mach-1");
    assertThat(server.takeRequest().getHeaders().get("Tamga-Environment")).isEqualTo("staging");
  }

  @Test
  void environmentThatCannotBeHeaderIsRefused() {
    for (String value : new String[] {"", "a b", "a\nb", "café"}) {
      assertThatThrownBy(() -> TamgaClient.builder("acct-123").environment(value))
          .isInstanceOf(IllegalArgumentException.class);
    }
  }

  @Test
  void eachMachineKeepsItsOwnSequence() throws Exception {
    InstallationIdentity identity = InstallationIdentity.loadOrCreate(new MemoryStateBackend());
    for (String value : new String[] {"s1", "t1", "s2", "t2"}) {
      enqueueMachine(meta(value, "OK"));
    }
    for (String machine : new String[] {"mach-1", "mach-2", "mach-1", "mach-2"}) {
      client.pingHeartbeatWithSequence(machine, identity.heartbeatSequence());
    }

    sentMeta();
    sentMeta();
    assertThat(sentMeta().get("sequence").asText()).isEqualTo("s1");
    assertThat(sentMeta().get("sequence").asText()).isEqualTo("t1");
  }

  @Test
  void recordWithOnePairIsStillRead() throws Exception {
    MemoryStateBackend storage = new MemoryStateBackend();
    storage.set(("{\"v\":1,\"installation_id\":\"" + ID
        + "\",\"machine_id\":\"mach-1\",\"sequence\":\"old\"}")
        .getBytes(StandardCharsets.UTF_8));
    enqueueMachine(meta("new", "OK"));

    client.pingHeartbeatWithSequence("mach-1",
        InstallationIdentity.loadOrCreate(storage).heartbeatSequence());

    assertThat(sentMeta().get("sequence").asText()).isEqualTo("old");
  }

  @Test
  void failedSavePresentsTheOldValueNextAndRecoversOnDuplicate() throws Exception {
    AtomicBoolean failWrites = new AtomicBoolean();
    MemoryStateBackend memory = new MemoryStateBackend();
    StateBackend flaky = new StateBackend() {
      @Override
      public byte[] load() {
        return memory.load();
      }

      @Override
      public void store(byte[] record) throws IOException {
        if (failWrites.get()) {
          throw new IOException("read only");
        }
        memory.store(record);
      }
    };
    final InstallationIdentity identity = InstallationIdentity.loadOrCreate(flaky);
    enqueueMachine(meta("s1", "ENROLLED"));
    enqueueMachine(meta("s2", "OK"));
    enqueueMachine(meta("s2", "DUPLICATE"));
    enqueueMachine(meta("s3", "OK"));
    client.pingHeartbeatWithSequence("mach-1", identity.heartbeatSequence());

    failWrites.set(true);
    assertThatThrownBy(
        () -> client.pingHeartbeatWithSequence("mach-1", identity.heartbeatSequence()))
        .isInstanceOf(TamgaInstallationIdentityException.class)
        .hasCauseInstanceOf(IOException.class);
    failWrites.set(false);
    HeartbeatPing recovered =
        client.pingHeartbeatWithSequence("mach-1", identity.heartbeatSequence());
    client.pingHeartbeatWithSequence("mach-1", identity.heartbeatSequence());

    assertThat(recovered.sequenceStatus()).isEqualTo(HeartbeatSequenceStatus.DUPLICATE);
    sentMeta();
    sentMeta();
    assertThat(sentMeta().get("sequence").asText()).isEqualTo("s1");
    assertThat(sentMeta().get("sequence").asText()).isEqualTo("s2");
  }

  @Test
  void pingWaitsForTheStoresLock(@TempDir Path dir) throws Exception {
    final InstallationIdentity identity =
        InstallationIdentity.loadOrCreate(FileStateBackend.forInstallationIdentity(dir));
    CountDownLatch held = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    Thread other = new Thread(() -> {
      try {
        FileStateBackend.forInstallationIdentity(dir).exclusive(() -> {
          held.countDown();
          try {
            return release.await(30, TimeUnit.SECONDS);
          } catch (InterruptedException e) {
            throw new IllegalStateException(e);
          }
        });
      } catch (IOException e) {
        throw new java.io.UncheckedIOException(e);
      }
    });
    other.start();
    assertThat(held.await(10, TimeUnit.SECONDS)).isTrue();
    enqueueMachine(meta("s1", "ENROLLED"));
    Thread ping = new Thread(
        () -> client.pingHeartbeatWithSequence("mach-1", identity.heartbeatSequence()));
    ping.start();

    Thread.sleep(300);
    assertThat(server.getRequestCount()).isZero();
    release.countDown();
    ping.join(10_000);
    other.join(10_000);
    assertThat(server.getRequestCount()).isEqualTo(1);
  }

  @Test
  void schedulerStillPingsWhenTheIdentityCannotBeRead() throws Exception {
    MemoryStateBackend storage = new MemoryStateBackend();
    final InstallationIdentity identity = InstallationIdentity.loadOrCreate(storage);
    storage.set("damaged".getBytes(StandardCharsets.UTF_8));
    List<String> events = new ArrayList<>();
    HeartbeatScheduler scheduler = HeartbeatScheduler.builder(client, "mach-1")
        .sequence(identity.heartbeatSequence())
        .onTick((machine, failure) -> events.add(
            failure == null ? "pinged" : failure.getClass().getSimpleName()))
        .build();
    enqueueMachine(null);

    scheduler.tick();

    assertThat(events).containsExactly("TamgaInstallationIdentityException", "pinged");
    ByteString body = server.takeRequest().getBody();
    assertThat(body == null || body.size() == 0).isTrue();
  }

  @Test
  void missingArgumentsAreRefused() {
    assertThatThrownBy(() -> InstallationIdentity.loadOrCreate(null))
        .isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> InstallationIdentity.fingerprintOf(null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> InstallationIdentity.fingerprintOf(""))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> CreateMachineOptions.ofInstallation(null, "lic-1"))
        .isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> client.pingHeartbeatWithSequence("mach-1", null))
        .isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> FingerprintMetadata.mergeInstallation(Map.of("fingerprint", "x")))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(FingerprintMetadata.mergeInstallation(null)).containsKey("fingerprint");
    // A null environment is the default, not an invalid value.
    TamgaClient.builder("acct-123").environment(null);
    assertThat(FingerprintMetadata.mergeInstallation(Map.of("team", "a")))
        .containsKeys("team", "fingerprint");
    assertThat(server.getRequestCount()).isZero();
  }

  @Test
  void onlyTheMostRecentlyPingedMachinesAreKept() {
    InstallationIdentity identity = InstallationIdentity.loadOrCreate(new MemoryStateBackend());

    identity.locked(() -> {
      for (int i = 0; i <= 16; i++) {
        identity.saveSequence("mach-" + i, "seq-" + i);
      }
      assertThat(identity.sequenceFor("mach-0")).isNull();
      assertThat(identity.sequenceFor("mach-1")).isEqualTo("seq-1");
      assertThat(identity.sequenceFor("mach-16")).isEqualTo("seq-16");
      return null;
    });
  }

  @Test
  void incompleteRecordsAreReadOrRefused() {
    MemoryStateBackend storage = new MemoryStateBackend();
    storage.set(("{\"v\":1,\"installation_id\":\"" + ID + "\",\"machine_id\":\"mach-1\"}")
        .getBytes(StandardCharsets.UTF_8));
    InstallationIdentity identity = InstallationIdentity.loadOrCreate(storage);
    assertThat(identity.locked(() -> identity.sequenceFor("mach-1"))).isNull();

    for (String damaged : new String[] {"{\"v\":1,\"installation_id\":5}",
        "{\"v\":1}"}) {
      storage.set(damaged.getBytes(StandardCharsets.UTF_8));
      assertThatThrownBy(() -> InstallationIdentity.loadOrCreate(storage))
          .isInstanceOf(TamgaInstallationIdentityException.class);
    }
  }

  @Test
  void schedulerReportsStatusAndFailedSaveWithoutPingingAgain() {
    MemoryStateBackend memory = new MemoryStateBackend();
    AtomicBoolean readOnly = new AtomicBoolean();
    final AtomicBoolean unreadable = new AtomicBoolean();
    StateBackend storage = new StateBackend() {
      @Override
      public byte[] load() throws IOException {
        if (unreadable.get()) {
          throw new IOException("unreadable");
        }
        return memory.load();
      }

      @Override
      public void store(byte[] record) throws IOException {
        if (readOnly.get()) {
          throw new IOException("read only");
        }
        memory.store(record);
      }
    };
    InstallationIdentity identity = InstallationIdentity.loadOrCreate(storage);
    final List<HeartbeatSequenceStatus> statuses = new ArrayList<>();
    final List<Throwable> failures = new ArrayList<>();
    final HeartbeatScheduler.Builder builder = HeartbeatScheduler.builder(client, "mach-1")
        .sequence(identity.heartbeatSequence())
        .onTick((machine, failure) -> failures.add(failure));
    enqueueMachine(meta("s1", "DUPLICATE"));
    enqueueMachine(meta("s2", "DUPLICATE"));
    enqueueMachine(meta("s3", "OK"));

    builder.build().tick();
    builder.onSequenceNotOk((machine, status) -> statuses.add(status)).build().tick();
    readOnly.set(true);
    builder.build().tick();

    assertThat(statuses).containsExactly(HeartbeatSequenceStatus.DUPLICATE);
    assertThat(failures).hasSize(3);
    assertThat(failures.get(2)).isInstanceOf(TamgaInstallationIdentityException.class);
    assertThat(server.getRequestCount()).isEqualTo(3);

    // Without a callback an unusable identity sends nothing at all.
    unreadable.set(true);
    HeartbeatScheduler.builder(client, "mach-1")
        .sequence(identity.heartbeatSequence())
        .build()
        .tick();
    assertThat(server.getRequestCount()).isEqualTo(3);
    assertThatThrownBy(() -> identity.locked(() -> identity.sequenceFor("mach-1")))
        .isInstanceOf(TamgaInstallationIdentityException.class);
  }
}
