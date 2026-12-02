package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.support.HwVectors;

/** {@code normalise.json}: raw value to normalised value, before the placeholder gate. */
class NormaliseVectorTest {

  static Stream<Arguments> cases() {
    return HwVectors.cases("normalise.json", "cases");
  }

  private static String run(JsonNode c) {
    String kind = c.get("kind").asText();
    switch (kind) {
      case "uuid-bytes":
        return Normalise.uuidBytes(HwVectors.hex(c.get("input").asText()),
            c.get("version").get(0).asInt(), c.get("version").get(1).asInt());
      case "serial-bytes":
      case "serial":
        return Normalise.serial(HwVectors.bytes(c, "input", "input_hex"));
      case "machine-id-bytes":
      case "machine-id":
        return Normalise.machineId(HwVectors.bytes(c, "input", "input_hex"));
      case "uuid-text":
        return Normalise.uuidText(HwVectors.bytes(c, "input", "input_hex"));
      case "mac-text":
        return Normalise.macText(HwVectors.bytes(c, "input", "input_hex"));
      case "mac-bytes":
        return Normalise.macBytes(HwVectors.hex(c.get("input").asText()));
      default:
        throw new IllegalStateException("unknown normalise kind: " + kind);
    }
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("cases")
  void normalisesAsTheVectorSays(String name, JsonNode c) {
    String actual = run(c);

    JsonNode expect = c.get("expect");
    if (expect.has("value")) {
      assertThat(actual).isEqualTo(expect.get("value").asText());
    } else {
      assertThat(expect.get("reason").asText()).isEqualTo("missing");
      assertThat(actual).isNull();
    }
  }
}
