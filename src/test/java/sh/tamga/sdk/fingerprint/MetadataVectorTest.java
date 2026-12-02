package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.support.HwVectors;

/** {@code metadata.json}: what an activation sends, and the reserved key. */
class MetadataVectorTest {

  private static final ObjectMapper JSON = new ObjectMapper();

  static Stream<Arguments> cases() {
    return HwVectors.cases("metadata.json", "cases");
  }

  private static Map<String, Object> caller(JsonNode c) {
    JsonNode node = c.get("caller_metadata");
    return node.isNull() ? null
        : JSON.convertValue(node, new TypeReference<LinkedHashMap<String, Object>>() {});
  }

  private static HardwareFingerprint detected(JsonNode input) {
    Source source = Source.fromLabel(input.get("source").asText());
    assertThat(source.strength().label()).isEqualTo(input.get("strength").asText());
    return new HardwareFingerprint("0".repeat(64), source);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("cases")
  void metadataIsWhatTheVectorSays(String name, JsonNode c) {
    JsonNode input = c.get("input");
    HardwareFingerprint hw = "detected".equals(input.get("kind").asText()) ? detected(input) : null;
    JsonNode expect = c.get("expect");

    if (expect.has("error")) {
      assertThat(expect.get("error").asText()).isEqualTo("reserved-key");
      assertThatThrownBy(() -> FingerprintMetadata.merge(hw, caller(c)))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageContaining(FingerprintMetadata.KEY);
      return;
    }
    JsonNode actual = JSON.valueToTree(FingerprintMetadata.merge(hw, caller(c)));

    assertThat(actual).isEqualTo(expect.get("metadata"));
    if (hw == null) {
      assertThat(actual.toString()).doesNotContain(input.get("value").asText());
    }
  }
}
