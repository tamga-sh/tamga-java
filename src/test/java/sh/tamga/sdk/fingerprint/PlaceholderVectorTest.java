package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.support.HwVectors;

/** {@code placeholders.json}: the gate on an already-normalised value. */
class PlaceholderVectorTest {

  static Stream<Arguments> cases() {
    return HwVectors.cases("placeholders.json", "cases");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("cases")
  void gateGivesTheVectorsVerdict(String name, JsonNode c) {
    boolean expected = "placeholder".equals(c.get("expect").asText());

    assertThat(Placeholders.isPlaceholder(c.get("value").asText())).isEqualTo(expected);
  }

  @Test
  void everyListedValueIsPlaceholderInOurOwnTable() {
    JsonNode lists = HwVectors.load("placeholders.json").get("lists");

    for (JsonNode uuid : lists.get("uuids")) {
      assertThat(Placeholders.isPlaceholder(uuid.asText())).as(uuid.asText()).isTrue();
    }
    for (JsonNode text : lists.get("strings")) {
      assertThat(Placeholders.isPlaceholder(text.asText())).as(text.asText()).isTrue();
    }
  }
}
