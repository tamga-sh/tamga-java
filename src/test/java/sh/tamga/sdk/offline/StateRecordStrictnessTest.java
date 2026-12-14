package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

/** The decrypted record is read strictly: any deviation from what this SDK writes is tampering. */
class StateRecordStrictnessTest {

  private static final ObjectMapper JSON = new ObjectMapper();

  /** A record with a pending request, an installed bundle, a receipt and a tombstone. */
  private ObjectNode full() throws IOException {
    Fixture fx = new Fixture();
    fx.install();
    fx.activator.createRequest(RequestKind.RENEW);
    StateRecord record = fx.sealer().open(fx.state.snapshot());
    record.tombstone("01936f3e-0000-7000-8000-00000000f001");
    record.receipts.add(new StateRecord.Receipt("01936f3e-0000-7000-8000-00000000f002",
        "n", "d", 5L, "t", "l", "m"));
    return (ObjectNode) JSON.readTree(record.toJson());
  }

  private static void assertTampered(JsonNode json) throws IOException {
    assertThatThrownBy(() -> StateRecord.fromJson(JSON.writeValueAsBytes(json)))
        .isInstanceOf(OfflineException.class)
        .extracting(e -> ((OfflineException) e).code())
        .isEqualTo(OfflineException.Code.STATE_TAMPERED);
  }

  private void assertMutationTampered(Consumer<ObjectNode> mutation) throws IOException {
    ObjectNode json = full();
    mutation.accept(json);
    assertTampered(json);
  }

  @Test
  void theUnmodifiedRecordRoundTrips() throws IOException {
    StateRecord parsed = StateRecord.fromJson(JSON.writeValueAsBytes(full()));

    assertThat(parsed.installed).isNotNull();
    assertThat(parsed.pending.kind).isEqualTo(RequestKind.RENEW);
    assertThat(parsed.receipts).hasSize(1);
    assertThat(parsed.tombstones).hasSize(1);
  }

  @Test
  void missingExpiryAndMissingOptionalIdsAreAccepted() throws IOException {
    ObjectNode json = full();
    ((ObjectNode) json.get("installed")).putNull("exp");
    ((ObjectNode) json.get("pending")).remove("license_id");
    ((ObjectNode) json.get("pending")).putNull("machine_id");

    StateRecord parsed = StateRecord.fromJson(JSON.writeValueAsBytes(json));

    assertThat(parsed.installed.exp).isNull();
    assertThat(parsed.pending.licenseId).isNull();
    assertThat(parsed.pending.machineId).isNull();
    ((ObjectNode) json.get("installed")).remove("exp");
    assertThat(StateRecord.fromJson(JSON.writeValueAsBytes(json)).installed.exp).isNull();
  }

  @Test
  void wrongVersionOrRootIsTampering() throws IOException {
    assertTampered(JSON.createArrayNode());
    assertTampered(JSON.getNodeFactory().nullNode());
    assertMutationTampered(json -> json.put("v", 2));
    assertMutationTampered(json -> json.put("v", "1"));
    assertMutationTampered(json -> json.put("v", 1.0));
    assertMutationTampered(json -> json.remove("v"));
    assertThatThrownBy(() -> StateRecord.fromJson("{".getBytes(java.nio.charset.StandardCharsets
        .UTF_8))).isInstanceOf(OfflineException.class);
    assertThatThrownBy(() -> StateRecord.fromJson(new byte[0]))
        .isInstanceOf(OfflineException.class);
  }

  @Test
  void malformedPendingRequestIsTampering() throws IOException {
    assertMutationTampered(json -> ((ObjectNode) json.get("pending")).put("kind", "deactivate"));
    assertMutationTampered(json -> ((ObjectNode) json.get("pending")).put("kind", "bogus"));
    assertMutationTampered(json -> ((ObjectNode) json.get("pending")).remove("kind"));
    assertMutationTampered(json -> ((ObjectNode) json.get("pending")).put("created", "5"));
    assertMutationTampered(json -> ((ObjectNode) json.get("pending")).put("created", 5.5));
    assertMutationTampered(json -> ((ObjectNode) json.get("pending")).put("nonce", 5));
    assertMutationTampered(json -> ((ObjectNode) json.get("pending")).put("license_id", 5));
    assertMutationTampered(json -> json.put("pending", "text"));
  }

  @Test
  void malformedReceiptOrInstalledBundleIsTampering() throws IOException {
    assertMutationTampered(json -> json.put("receipts", "text"));
    assertMutationTampered(json -> ((ObjectNode) json.get("receipts").get(0)).remove("jti"));
    assertMutationTampered(json -> ((ObjectNode) json.get("receipts").get(0)).put("created",
        "x"));
    assertMutationTampered(json -> ((ObjectNode) json.get("installed")).remove("bundle"));
    assertMutationTampered(json -> ((ObjectNode) json.get("installed")).put("exp", "x"));
    assertMutationTampered(json -> ((ObjectNode) json.get("installed")).put("iat", 1.5));
    assertMutationTampered(json -> ((ObjectNode) json.get("installed")).put("machine_id", 1));
    assertMutationTampered(json -> json.put("installed", 5));
  }

  @Test
  void malformedMarkOrCounterIsTampering() throws IOException {
    assertMutationTampered(json -> json.remove("tombstones"));
    assertMutationTampered(json -> json.put("tombstones", "x"));
    assertMutationTampered(json -> ((ArrayNode) json.get("tombstones")).add(5));
    assertMutationTampered(json -> json.remove("high_water"));
    assertMutationTampered(json -> json.put("high_water", "9"));
    assertMutationTampered(json -> json.put("high_water", new java.math.BigInteger(
        "1" + new String(new char[30]).replace('\0', '0'))));
    assertMutationTampered(json -> json.remove("writes"));
    assertMutationTampered(json -> json.put("writes", -0.5));
  }
}
