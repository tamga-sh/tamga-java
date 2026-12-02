package sh.tamga.sdk.fingerprint;

import static sh.tamga.sdk.fingerprint.VectorAssert.assertOutcome;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.support.HwVectors;

/** {@code smbios.json} (table only) and {@code smbios-raw.json} (through the header). */
class SmbiosVectorTest {

  static Stream<Arguments> tables() {
    return HwVectors.cases("smbios.json", "cases");
  }

  static Stream<Arguments> raws() {
    return HwVectors.cases("smbios-raw.json", "cases");
  }

  private static void check(Smbios.Fields fields, JsonNode expect) {
    assertOutcome(fields.systemUuid(), expect.get("system_uuid"));
    assertOutcome(fields.systemSerial(), expect.get("system_serial"));
    assertOutcome(fields.boardSerial(), expect.get("board_serial"));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("tables")
  void walkGivesTheVectorsThreeResults(String name, JsonNode c) {
    byte[] table = HwVectors.hex(c.get("table_hex").asText());

    check(Smbios.walk(c.get("version").get(0).asInt(), c.get("version").get(1).asInt(), table),
        c.get("expect"));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("raws")
  void rawBufferGivesTheVectorsThreeResults(String name, JsonNode c) {
    check(Smbios.parseRaw(HwVectors.hex(c.get("raw_hex").asText())), c.get("expect"));
  }
}
