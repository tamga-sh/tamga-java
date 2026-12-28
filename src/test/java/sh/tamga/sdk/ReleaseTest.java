package sh.tamga.sdk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.error.TamgaApiException;
import sh.tamga.sdk.model.OffsetPage;
import sh.tamga.sdk.model.Release;
import sh.tamga.sdk.model.ReleaseListOptions;
import sh.tamga.sdk.model.UpgradeCheckOptions;

/** The release listing, the single release, the image upgrade check and the newer error codes. */
class ReleaseTest {

  private static final String RELEASE = "{\"type\":\"releases\",\"id\":\"rel-1\","
      + "\"attributes\":{\"productId\":\"p-1\",\"version\":\"1.4.0\"}}";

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
  void tearDown() {
    server.close();
  }

  private void enqueue(int status, String body) {
    server.enqueue(new MockResponse.Builder()
        .code(status)
        .addHeader("Content-Type", "application/vnd.api+json")
        .body(body)
        .build());
  }

  @Test
  void listSendsPageAndFiltersAndReadsThePageMeta() throws Exception {
    enqueue(200, "{\"data\":[" + RELEASE + "],\"meta\":{\"page\":"
        + "{\"number\":2,\"size\":1,\"total\":3,\"totalPages\":3}}}");

    OffsetPage<Release> page = client.listReleases(ReleaseListOptions.defaults()
        .page(2).size(1).productId("p-1").channel("stable").status("PUBLISHED"));

    RecordedRequest request = server.takeRequest();
    assertThat(request.getUrl().encodedPath()).isEqualTo("/v1/accounts/acct-123/releases");
    assertThat(request.getUrl().queryParameter("page[number]")).isEqualTo("2");
    assertThat(request.getUrl().queryParameter("page[size]")).isEqualTo("1");
    assertThat(request.getUrl().queryParameter("filter[product]")).isEqualTo("p-1");
    assertThat(request.getUrl().queryParameter("filter[channel]")).isEqualTo("stable");
    assertThat(request.getUrl().queryParameter("filter[status]")).isEqualTo("PUBLISHED");
    assertThat(page.items()).extracting(Release::id).containsExactly("rel-1");
    assertThat(page.total()).isEqualTo(3);
    assertThat(page.hasNextPage()).isTrue();
  }

  @Test
  void defaultListAsksForTheFirstPageAtTheMaximumSize() throws Exception {
    enqueue(200, "{\"data\":[]}");

    client.listReleases(ReleaseListOptions.defaults());

    assertThat(server.takeRequest().getUrl().encodedQuery())
        .isEqualTo("page%5Bnumber%5D=1&page%5Bsize%5D=100");
  }

  @Test
  void getReadsOneRelease() throws Exception {
    enqueue(200, "{\"data\":" + RELEASE + "}");

    assertThat(client.getRelease("rel-1").version()).isEqualTo("1.4.0");
    assertThat(server.takeRequest().getUrl().encodedPath())
        .isEqualTo("/v1/accounts/acct-123/releases/rel-1");
  }

  @Test
  void upgradeCheckSendsThePackageForImages() throws Exception {
    server.enqueue(new MockResponse.Builder().code(204).build());

    client.checkForUpgrade(
        UpgradeCheckOptions.of("p-1", "linux/amd64", "oci", "1.0.0", "stable")
            .withPackageKey("my-app")
            .withConstraint(">=1.0.0"));

    RecordedRequest request = server.takeRequest();
    assertThat(request.getUrl().queryParameter("package")).isEqualTo("my-app");
    assertThat(request.getUrl().queryParameter("platform")).isEqualTo("linux/amd64");
    assertThat(request.getUrl().queryParameter("constraint")).isEqualTo(">=1.0.0");
  }

  @Test
  void newerErrorCodesKeepStatusCodeAndDetail() {
    String[][] cases = {
        {"400", "INVALID_QUERY"}, {"400", "INVALID_PATH"}, {"400", "INVALID_REQUEST_BODY"},
        {"415", "UNSUPPORTED_MEDIA_TYPE"}, {"422", "UNPROCESSABLE_BODY"}};
    for (String[] c : cases) {
      enqueue(Integer.parseInt(c[0]),
          "{\"errors\":[{\"code\":\"" + c[1] + "\",\"detail\":\"why\"}]}");
      assertThatThrownBy(() -> client.getRelease("rel-1"))
          .isInstanceOfSatisfying(TamgaApiException.class, e -> {
            assertThat(e.httpStatus()).isEqualTo(Integer.parseInt(c[0]));
            assertThat(e.code()).isEqualTo(c[1]);
            assertThat(e.error().detail()).isEqualTo("why");
          });
    }
  }

  @Test
  void unfinishedArtifactDownloadIsTyped() {
    enqueue(409, "{\"errors\":[{\"code\":\"ARTIFACT_NOT_READY\",\"detail\":\"no\"}]}");

    assertThatThrownBy(() -> client.requestArtifactDownload("art-1"))
        .isInstanceOf(TamgaApiException.ArtifactNotReadyException.class);
  }

  @Test
  void nullArgumentsAreRejectedByName() {
    assertThatThrownBy(() -> client.listReleases(null))
        .isInstanceOf(NullPointerException.class).hasMessage("options");
    assertThatThrownBy(() -> client.getRelease(null))
        .isInstanceOf(NullPointerException.class).hasMessage("releaseId");
    assertThatThrownBy(
        () -> assertThat(ReleaseListOptions.defaults().productId(null)).isNull())
        .isInstanceOf(NullPointerException.class).hasMessage("productId");
    assertThatThrownBy(
        () -> assertThat(ReleaseListOptions.defaults().channel(null)).isNull())
        .isInstanceOf(NullPointerException.class).hasMessage("channel");
    assertThatThrownBy(
        () -> assertThat(ReleaseListOptions.defaults().status(null)).isNull())
        .isInstanceOf(NullPointerException.class).hasMessage("status");
    assertThatThrownBy(
        () -> assertThat(UpgradeCheckOptions.of("p", "l", "oci", "1.0.0", "stable")
            .withPackageKey(null)).isNull())
        .isInstanceOf(NullPointerException.class).hasMessage("packageKey");
    assertThat(server.getRequestCount()).isZero();
  }
}
