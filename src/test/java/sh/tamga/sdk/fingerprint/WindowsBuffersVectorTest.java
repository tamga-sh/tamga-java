package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static sh.tamga.sdk.fingerprint.VectorAssert.assertOutcome;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.support.HwVectors;

/** {@code windows-buffers.json}: the parsers run on every OS, with no Windows call in sight. */
class WindowsBuffersVectorTest {

  static Stream<Arguments> descriptors() {
    return HwVectors.cases("windows-buffers.json", "storage_descriptors");
  }

  static Stream<Arguments> extents() {
    return HwVectors.cases("windows-buffers.json", "disk_extents");
  }

  static Stream<Arguments> adapters() {
    return HwVectors.cases("windows-buffers.json", "adapters");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("descriptors")
  void storageDescriptorSerial(String name, JsonNode c) {
    byte[] buffer = HwVectors.hex(c.get("buffer_hex").asText());

    assertOutcome(WindowsBuffers.storageSerial(buffer), c.get("expect"));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("extents")
  void lowestDiskNumber(String name, JsonNode c) {
    byte[] buffer = HwVectors.hex(c.get("buffer_hex").asText());

    Outcome actual = WindowsBuffers.lowestDisk(buffer);

    JsonNode expect = c.get("expect");
    if (expect.has("disk_number")) {
      assertThat(actual.isValue()).isTrue();
      assertThat(Long.parseLong(actual.value())).isEqualTo(expect.get("disk_number").asLong());
    } else {
      assertOutcome(actual, expect);
    }
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("adapters")
  void adapterSelection(String name, JsonNode c) {
    List<WindowsApi.Adapter> list = new ArrayList<>();
    for (JsonNode a : c.get("adapters")) {
      list.add(new WindowsApi.Adapter(a.get("adapter_name").asText(), a.get("if_type").asInt(),
          HwVectors.hex(a.get("physical_address_hex").asText())));
    }

    assertOutcome(WindowsBuffers.adapterMac(list), c.get("expect"));
  }
}
