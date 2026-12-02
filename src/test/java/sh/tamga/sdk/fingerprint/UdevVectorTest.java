package sh.tamga.sdk.fingerprint;

import static sh.tamga.sdk.fingerprint.VectorAssert.assertOutcome;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.support.HwVectors;

/** {@code linux-udev.json}: udev bytes to disk serial. */
class UdevVectorTest {

  static Stream<Arguments> cases() {
    return HwVectors.cases("linux-udev.json", "cases");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("cases")
  void diskSerialIsWhatTheVectorSays(String name, JsonNode c) {
    byte[] text = HwVectors.bytes(c, "text", "text_hex");

    assertOutcome(OrderedFallback.resolve(Udev.candidates(text)), c.get("expect"));
  }
}
