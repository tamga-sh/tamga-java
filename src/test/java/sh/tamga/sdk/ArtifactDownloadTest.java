package sh.tamga.sdk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import okhttp3.OkHttpClient;
import okio.ByteString;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import sh.tamga.sdk.error.TamgaArtifactIntegrityException;
import sh.tamga.sdk.error.TamgaArtifactIntegrityException.Failure;
import sh.tamga.sdk.error.TamgaTransportException;
import sh.tamga.sdk.model.ArtifactDownload;

/** Downloading the bytes and checking them against the published size and checksum. */
class ArtifactDownloadTest {

  private static final byte[] BODY = "the release bytes".getBytes(StandardCharsets.UTF_8);

  private MockWebServer api;
  private MockWebServer storage;
  private TamgaClient client;

  @BeforeEach
  void setUp() throws IOException {
    api = new MockWebServer();
    api.start();
    storage = new MockWebServer();
    storage.start();
    OkHttpClient custom = new OkHttpClient.Builder()
        .followRedirects(false)
        .addInterceptor(chain -> chain.proceed(
            chain.request().newBuilder().header("X-App-Secret", "s3cret").build()))
        .build();
    client = TamgaClient.builder("acct-123")
        .host(api.url("/").toString())
        .auth(AuthTransport.licenseKey("lic-abc"))
        .httpClient(custom)
        .build();
  }

  @AfterEach
  void tearDown() {
    api.close();
    storage.close();
  }

  private static byte[] digest(String algorithm) {
    try {
      return MessageDigest.getInstance(algorithm).digest(BODY);
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }

  private static String sha256Hex() {
    return ByteString.of(digest("SHA-256")).hex();
  }

  private void enqueueArtifact(Long filesize, String checksum) {
    api.enqueue(new MockResponse.Builder()
        .code(200)
        .addHeader("Content-Type", "application/vnd.api+json")
        .body("{\"data\":{\"id\":\"art-1\",\"type\":\"artifacts\",\"attributes\":{"
            + "\"filename\":\"app.bin\",\"filesize\":" + filesize + ",\"checksum\":"
            + (checksum == null ? "null" : "\"" + checksum + "\"")
            + ",\"redirectUrl\":\"" + storage.url("/o/app.bin?sig=abc") + "\"}}}")
        .build());
  }

  private void enqueueBytes(int status) {
    storage.enqueue(new MockResponse.Builder()
        .code(status)
        .body(new String(BODY, StandardCharsets.UTF_8))
        .build());
  }

  private ByteArrayOutputStream download(Long filesize, String checksum) {
    enqueueArtifact(filesize, checksum);
    enqueueBytes(200);
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    client.downloadArtifact("art-1", out);
    return out;
  }

  private void assertFails(Long filesize, String checksum, Failure failure) {
    assertThatThrownBy(() -> download(filesize, checksum))
        .isInstanceOfSatisfying(TamgaArtifactIntegrityException.class, e -> {
          assertThat(e.failure()).isEqualTo(failure);
          assertThat(e.artifactId()).isEqualTo("art-1");
        });
  }

  @Test
  void everyDigestTheServerAcceptsVerifiesInHexAndBase64() {
    for (String algorithm : new String[] {"SHA-256", "SHA-384", "SHA-512"}) {
      byte[] value = digest(algorithm);
      for (String checksum : new String[] {
          ByteString.of(value).hex(),
          Base64.getEncoder().encodeToString(value),
          Base64.getEncoder().withoutPadding().encodeToString(value)}) {
        assertThat(download((long) BODY.length, checksum).toByteArray()).isEqualTo(BODY);
      }
    }
  }

  @Test
  void storageGetsNoCredentialNoInterceptorAndAsksForNoCompression() throws Exception {
    download((long) BODY.length, sha256Hex());

    RecordedRequest request = storage.takeRequest();
    assertThat(request.getHeaders().get("Authorization")).isNull();
    assertThat(request.getHeaders().get("X-App-Secret")).isNull();
    assertThat(request.getHeaders().get("Accept-Encoding")).isEqualTo("identity");
    assertThat(request.getUrl().queryParameter("sig")).isEqualTo("abc");
  }

  @Test
  void artifactWithoutChecksumIsRefusedBeforeAnyByteIsFetched(@TempDir Path dir)
      throws IOException {
    for (String checksum : new String[] {null, ""}) {
      enqueueArtifact((long) BODY.length, checksum);
      assertThatThrownBy(() -> client.downloadArtifact("art-1", new ByteArrayOutputStream()))
          .isInstanceOfSatisfying(TamgaArtifactIntegrityException.class,
              e -> assertThat(e.failure()).isEqualTo(Failure.MISSING_CHECKSUM));
      enqueueArtifact((long) BODY.length, checksum);
      assertThatThrownBy(() -> client.downloadArtifactToFile("art-1", dir.resolve("app.bin")))
          .isInstanceOf(TamgaArtifactIntegrityException.class);
    }
    assertThat(storage.getRequestCount()).isZero();
    assertThat(listing(dir)).isZero();
  }

  @Test
  void redirectFromStorageIsAnErrorAndIsNotFollowed() {
    for (int status : new int[] {301, 302, 303, 307, 308}) {
      enqueueArtifact((long) BODY.length, sha256Hex());
      storage.enqueue(new MockResponse.Builder()
          .code(status)
          .addHeader("Location", storage.url("/elsewhere").toString())
          .build());
      int before = storage.getRequestCount();
      assertThatThrownBy(() -> client.downloadArtifact("art-1", new ByteArrayOutputStream()))
          .isInstanceOf(TamgaTransportException.class)
          .hasMessageContaining(Integer.toString(status));
      assertThat(storage.getRequestCount()).isEqualTo(before + 1);
    }
  }

  @Test
  void nullArgumentsAreRejectedByName() {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    assertThatThrownBy(() -> client.downloadArtifact(null, out))
        .isInstanceOf(NullPointerException.class).hasMessage("artifactId");
    assertThatThrownBy(() -> client.downloadArtifact("art-1", null))
        .isInstanceOf(NullPointerException.class).hasMessage("destination");
    assertThatThrownBy(() -> client.downloadArtifactToFile(null, Path.of("a")))
        .isInstanceOf(NullPointerException.class).hasMessage("artifactId");
    assertThatThrownBy(() -> client.downloadArtifactToFile("art-1", null))
        .isInstanceOf(NullPointerException.class).hasMessage("target");
    assertThatThrownBy(() -> client.requestArtifactDownload(null))
        .isInstanceOf(NullPointerException.class).hasMessage("artifactId");
    assertThat(api.getRequestCount()).isZero();
  }

  @Test
  void mismatchesAreTypedFailures() {
    String other = "00".repeat(32);
    assertFails((long) BODY.length, other, Failure.CHECKSUM_MISMATCH);
    assertFails(BODY.length + 1L, sha256Hex(), Failure.SIZE_MISMATCH);
    assertFails(BODY.length - 1L, sha256Hex(), Failure.SIZE_MISMATCH);
  }

  @Test
  void checksumThatCannotBeVerifiedFailsBeforeAnyByteIsFetched() {
    for (String checksum : new String[] {"d41d8cd98f00b204e9800998ecf8427e", "abc", "not/a?sum"}) {
      enqueueArtifact((long) BODY.length, checksum);
      assertThatThrownBy(() -> client.downloadArtifact("art-1", new ByteArrayOutputStream()))
          .isInstanceOfSatisfying(TamgaArtifactIntegrityException.class,
              e -> assertThat(e.failure()).isEqualTo(Failure.UNSUPPORTED_CHECKSUM));
    }
    assertThat(storage.getRequestCount()).isZero();
  }

  @Test
  void fileIsReplacedOnlyByVerifiedBytes(@TempDir Path dir) throws IOException {
    Path target = Files.write(dir.resolve("app.bin"), new byte[] {1, 2, 3});

    enqueueArtifact((long) BODY.length, "00".repeat(32));
    enqueueBytes(200);
    assertThatThrownBy(() -> client.downloadArtifactToFile("art-1", target))
        .isInstanceOf(TamgaArtifactIntegrityException.class);
    assertThat(Files.readAllBytes(target)).containsExactly(1, 2, 3);
    assertThat(listing(dir)).isEqualTo(1);

    enqueueArtifact((long) BODY.length, sha256Hex());
    enqueueBytes(200);
    ArtifactDownload result = client.downloadArtifactToFile("art-1", target);
    assertThat(result.checksumVerified()).isTrue();
    assertThat(Files.readAllBytes(target)).isEqualTo(BODY);
    assertThat(listing(dir)).isEqualTo(1);
  }

  private static long listing(Path dir) throws IOException {
    try (Stream<Path> entries = Files.list(dir)) {
      return entries.count();
    }
  }

  @Test
  void storageRefusalIsReportedWithoutTheUrl(@TempDir Path dir) throws IOException {
    enqueueArtifact((long) BODY.length, sha256Hex());
    enqueueBytes(403);

    assertThatThrownBy(() -> client.downloadArtifactToFile("art-1", dir.resolve("app.bin")))
        .isInstanceOf(TamgaTransportException.class)
        .hasMessageContaining("403")
        .hasMessageNotContaining("sig=");
    assertThat(listing(dir)).isZero();
  }

  @Test
  void destinationFailuresAreNotReportedAsNetworkFailures(@TempDir Path dir) throws IOException {
    enqueueArtifact((long) BODY.length, sha256Hex());
    enqueueBytes(200);
    try (OutputStream full = new OutputStream() {
      @Override
      public void write(int b) throws IOException {
        throw new IOException("disk full");
      }
    }) {
      assertThatThrownBy(() -> client.downloadArtifact("art-1", full))
          .isInstanceOf(UncheckedIOException.class);
    }

    enqueueArtifact((long) BODY.length, sha256Hex());
    assertThatThrownBy(
        () -> client.downloadArtifactToFile("art-1", dir.resolve("missing").resolve("a")))
        .isInstanceOf(UncheckedIOException.class);
  }

  @Test
  void interruptedDownloadLeavesNoPartialFile(@TempDir Path dir) throws Exception {
    enqueueArtifact((long) BODY.length, sha256Hex());
    storage.enqueue(new MockResponse.Builder()
        .code(200)
        .body(new String(BODY, StandardCharsets.UTF_8))
        .throttleBody(2, 200, TimeUnit.MILLISECONDS)
        .build());
    AtomicReference<Throwable> failure = new AtomicReference<>();
    Thread download = new Thread(() -> {
      try {
        client.downloadArtifactToFile("art-1", dir.resolve("app.bin"));
      } catch (RuntimeException e) {
        failure.set(e);
      }
    });
    download.start();
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (listing(dir) == 0 && System.nanoTime() < deadline) {
      Thread.sleep(10);
    }
    assertThat(listing(dir)).isEqualTo(1);

    download.interrupt();
    download.join(10_000);

    assertThat(failure.get()).isNotNull();
    assertThat(listing(dir)).isZero();
  }

  @Test
  void storageGetsNoEnvironmentHeaderEither() throws Exception {
    TamgaClient staging = TamgaClient.builder("acct-123")
        .host(api.url("/").toString())
        .auth(AuthTransport.licenseKey("lic-abc"))
        .environment("staging")
        .build();
    enqueueArtifact((long) BODY.length, sha256Hex());
    enqueueBytes(200);

    staging.downloadArtifact("art-1", new ByteArrayOutputStream());

    assertThat(api.takeRequest().getHeaders().get("Tamga-Environment")).isEqualTo("staging");
    RecordedRequest request = storage.takeRequest();
    assertThat(request.getHeaders().get("Tamga-Environment")).isNull();
    assertThat(request.getHeaders().get("Authorization")).isNull();
  }

  @Test
  void artifactWithoutPublishedSizeIsVerifiedByChecksumAlone() {
    assertThat(download(null, sha256Hex()).toByteArray()).isEqualTo(BODY);
  }

  @Test
  void paddedHexIsNotAchecksum() {
    enqueueArtifact((long) BODY.length, "ab==");

    assertThatThrownBy(() -> client.downloadArtifact("art-1", new ByteArrayOutputStream()))
        .isInstanceOfSatisfying(TamgaArtifactIntegrityException.class,
            e -> assertThat(e.failure()).isEqualTo(Failure.UNSUPPORTED_CHECKSUM));
  }

  @Test
  void unreachableStorageIsTransportFailureWithoutTheUrl() {
    enqueueArtifact((long) BODY.length, sha256Hex());
    storage.close();

    assertThatThrownBy(() -> client.downloadArtifact("art-1", new ByteArrayOutputStream()))
        .isInstanceOf(TamgaTransportException.class)
        .hasMessageNotContaining("sig=");
  }

  @Test
  void destinationIsRequired() {
    assertThatThrownBy(() -> client.downloadArtifact("art-1", null))
        .isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> client.downloadArtifactToFile("art-1", null))
        .isInstanceOf(NullPointerException.class);
    assertThat(api.getRequestCount()).isZero();
  }
}
