package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.support.HwVectors;

/** {@code hardware-fingerprint.json}: the hash, and the namespaces that must be refused. */
class HardwareFingerprintVectorTest {

  static Stream<Arguments> vectors() {
    return HwVectors.cases("hardware-fingerprint.json", "vectors");
  }

  static Stream<Arguments> invalidNamespaces() {
    return HwVectors.cases("hardware-fingerprint.json", "invalid_namespaces");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("vectors")
  void hashesToTheVectorsFingerprint(String name, JsonNode c) {
    Source source = Source.fromLabel(c.get("source").asText());

    assertThat(source.strength().label()).isEqualTo(c.get("strength").asText());
    assertThat(Detector.create(c.get("namespace").asText()).hash(source, c.get("value").asText()))
        .isEqualTo(c.get("fingerprint").asText());
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("invalidNamespaces")
  void refusesTheNamespaceBeforeAnything(String name, JsonNode c) {
    assertThatThrownBy(() -> HardwareFingerprints.detector(c.get("namespace").asText()))
        .isInstanceOf(InvalidNamespaceException.class);
  }
}
