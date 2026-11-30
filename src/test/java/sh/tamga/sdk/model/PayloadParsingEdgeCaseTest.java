package sh.tamga.sdk.model;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/** The strict readers behind verified-file parsing, and the lenient ones beside them. */
class PayloadParsingEdgeCaseTest {

  private static byte[] bytes(String json) {
    return json.getBytes(StandardCharsets.UTF_8);
  }

  private static final String META = "\"meta\":{\"iat\":1,\"jti\":\"j\",\"kid\":\"k\"}";

  @Test
  void licensePayloadThatIsNotAnObjectIsRejected() {
    assertThatThrownBy(() -> License.parseResourcePayload(bytes("[]")))
        .isInstanceOf(IOException.class).hasMessageContaining("empty");
    assertThatThrownBy(() -> License.parseResourcePayload(bytes("null")))
        .isInstanceOf(IOException.class);
    assertThatThrownBy(() -> License.parseResourcePayloadWithClaims(bytes("\"text\"")))
        .isInstanceOf(IOException.class);
  }

  @Test
  void licensePayloadWithoutDataObjectIsRejected() {
    assertThatThrownBy(() -> License.parseResourcePayload(bytes("{\"data\":null}")))
        .isInstanceOf(IOException.class).hasMessageContaining("data");
    assertThatThrownBy(() -> License.parseResourcePayloadWithClaims(bytes("{" + META + "}")))
        .isInstanceOf(IOException.class).hasMessageContaining("data");
  }

  @Test
  void licensePayloadWithoutMetaIsPreV2File() {
    assertThatThrownBy(() -> License.parseResourcePayloadWithClaims(bytes(
        "{\"data\":{\"id\":\"l\",\"attributes\":{\"policy_id\":\"p\",\"product_id\":\"q\"}}}")))
        .isInstanceOf(IOException.class).hasMessageContaining("pre-v2");
  }

  @Test
  void signedIdsMustBeNonEmptyText() {
    String attrs = "{\"policy_id\":%s,\"product_id\":%s}";
    for (String bad : new String[] {"1", "\"\"", "null"}) {
      byte[] json = bytes("{\"data\":{\"id\":\"l\",\"attributes\":"
          + String.format(attrs, bad, "\"q\"") + "}," + META + "}");
      assertThatThrownBy(() -> License.parseResourcePayloadWithClaims(json))
          .describedAs(bad).isInstanceOf(IOException.class).hasMessageContaining("policy_id");
    }
  }

  @Test
  void numericExpiryIsUnreadableAndNullOneIsAbsent() throws IOException {
    String ids = "\"policy_id\":\"p\",\"product_id\":\"q\"";
    assertThatThrownBy(() -> License.parseResourcePayloadWithClaims(bytes(
        "{\"data\":{\"id\":\"l\",\"attributes\":{" + ids + ",\"expiry\":12345}}," + META + "}")))
        .isInstanceOf(IOException.class).hasMessageContaining("expiry");

    License.LicenseWithClaims ok = License.parseResourcePayloadWithClaims(bytes(
        "{\"data\":{\"id\":\"l\",\"attributes\":{" + ids + ",\"expiry\":null,\"suspended\":null}},"
            + META + "}"));
    assertThat(ok.license().expiry()).isNull();
    assertThat(ok.license().suspended()).isFalse();
  }

  @Test
  void entitlementsKeepOnlyTextItemsAndIgnoreNonArray() throws IOException {
    String ids = "\"policy_id\":\"p\",\"product_id\":\"q\"";
    License mixed = License.parseResourcePayloadWithClaims(bytes(
        "{\"data\":{\"id\":\"l\",\"attributes\":{" + ids
            + ",\"entitlements\":[\"A\",7,null,\"B\"]}}," + META + "}")).license();
    License notArray = License.parseResourcePayloadWithClaims(bytes(
        "{\"data\":{\"id\":\"l\",\"attributes\":{" + ids + ",\"entitlements\":\"A\"}}," + META
            + "}")).license();

    assertThat(mixed.entitlements()).containsExactly("A", "B");
    assertThat(notArray.entitlements()).isNull();
  }

  @Test
  void licenseToStringHandlesMissingKeyAndEqualityTracksTheBoundIds() throws IOException {
    License one = License.parseResourcePayload(bytes(
        "{\"data\":{\"id\":\"l\",\"attributes\":{\"policy_id\":\"p\",\"product_id\":\"q\"}}}"));
    License other = License.parseResourcePayload(bytes(
        "{\"data\":{\"id\":\"l\",\"attributes\":{\"policy_id\":\"p\",\"product_id\":\"r\"}}}"));

    assertThat(one.toString()).contains("key=null");
    assertThat(one).isNotEqualTo(other).isEqualTo(one);
    assertThat(one.hashCode()).isNotEqualTo(other.hashCode());
  }

  @Test
  void machinePayloadEdgeCases() throws IOException {
    assertThatThrownBy(() -> Machine.parseResourcePayload(bytes("[]")))
        .isInstanceOf(IOException.class);
    assertThatThrownBy(() -> Machine.parseResourcePayload(bytes("{}")))
        .isInstanceOf(IOException.class).hasMessageContaining("data");
    assertThatThrownBy(() -> Machine.parseResourcePayloadWithClaims(bytes(
        "{\"data\":{\"id\":\"m\",\"attributes\":{}}}")))
        .isInstanceOf(IOException.class).hasMessageContaining("pre-v2");

    Machine.MachineWithClaims ok = Machine.parseResourcePayloadWithClaims(bytes(
        "{\"data\":{\"id\":\"m\",\"attributes\":{\"fingerprint\":\"f\",\"license_id\":\"l\","
            + "\"policy_id\":\"p\"}}," + META + "}"));
    Machine same = Machine.parseResourcePayload(bytes(
        "{\"data\":{\"id\":\"m\",\"attributes\":{\"fingerprint\":\"f\",\"license_id\":\"l\","
            + "\"policy_id\":\"p\"}}}"));
    Machine otherLicense = Machine.parseResourcePayload(bytes(
        "{\"data\":{\"id\":\"m\",\"attributes\":{\"fingerprint\":\"f\",\"license_id\":\"x\","
            + "\"policy_id\":\"p\"}}}"));

    assertThat(ok.machine()).isEqualTo(same).isNotEqualTo(otherLicense);
    assertThat(ok.machine().hashCode()).isEqualTo(same.hashCode());
    assertThat(ok.raw().path("meta").path("kid").asText()).isEqualTo("k");
  }
}
