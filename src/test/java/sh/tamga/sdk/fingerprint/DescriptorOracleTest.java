package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.support.HwVectors;

/**
 * The smoke test's oracle against the shared vectors: it must classify every descriptor vector as
 * the vector says (value with the same serial, placeholder, or missing with a named condition). If
 * the oracle drifted from the contract, this would say so before a CI runner did.
 */
class DescriptorOracleTest {

  static Stream<Arguments> descriptors() {
    return HwVectors.cases("windows-buffers.json", "storage_descriptors");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("descriptors")
  void theOracleAgreesWithEveryDescriptorVector(String name, JsonNode c) {
    byte[] buffer = HwVectors.hex(c.get("buffer_hex").asText());
    JsonNode expect = c.get("expect");

    DescriptorOracle.Verdict verdict = DescriptorOracle.classify(buffer);

    if (expect.has("value")) {
      assertThat(verdict.kind()).isEqualTo(DescriptorOracle.Kind.VALUE);
      assertThat(verdict.serial()).isEqualTo(expect.get("value").asText());
      assertThat(verdict.condition()).isNull();
    } else if ("placeholder".equals(expect.get("reason").asText())) {
      assertThat(verdict.kind()).isEqualTo(DescriptorOracle.Kind.PLACEHOLDER);
    } else {
      assertThat(verdict.kind()).isEqualTo(DescriptorOracle.Kind.MISSING);
      assertThat(verdict.condition()).as("a missing vector has a defined condition")
          .isNotNull();
    }
  }
}
