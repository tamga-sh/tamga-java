package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.support.HwVectors;

/**
 * The parsers never trust a length from the firmware or the kernel, so on any input they must
 * return a result and never throw or read out of bounds. A fixed seed keeps a failure reproducible.
 */
class SmbiosPropertyTest {

  private static final long SEED = 0x7a6d6761L;
  private static final int ITERATIONS = 20_000;

  @Test
  void walkNeverThrowsOnArbitraryBytes() {
    Random random = new Random(SEED);

    for (int i = 0; i < ITERATIONS; i++) {
      byte[] table = new byte[random.nextInt(200)];
      random.nextBytes(table);
      assertThat(Smbios.walk(random.nextInt(256), random.nextInt(256), table)).isNotNull();
      assertThat(Smbios.parseRaw(table)).isNotNull();
    }
  }

  @Test
  void walkNeverThrowsOnMutatedRealTables() {
    List<byte[]> seeds = new ArrayList<>();
    for (JsonNode c : HwVectors.load("smbios.json").get("cases")) {
      seeds.add(HwVectors.hex(c.get("table_hex").asText()));
    }
    for (JsonNode c : HwVectors.load("smbios-raw.json").get("cases")) {
      seeds.add(HwVectors.hex(c.get("raw_hex").asText()));
    }
    Random random = new Random(SEED);

    for (int i = 0; i < ITERATIONS; i++) {
      byte[] mutated = seeds.get(random.nextInt(seeds.size())).clone();
      for (int flips = 1 + random.nextInt(4); flips > 0 && mutated.length > 0; flips--) {
        mutated[random.nextInt(mutated.length)] = (byte) random.nextInt(256);
      }
      int cut = mutated.length == 0 ? 0 : random.nextInt(mutated.length + 1);
      byte[] truncated = java.util.Arrays.copyOf(mutated, cut);
      assertThat(Smbios.walk(2, 6, truncated)).isNotNull();
      assertThat(Smbios.parseRaw(truncated)).isNotNull();
    }
  }

  @Test
  void windowsBuffersAndUdevNeverThrowOnArbitraryBytes() {
    Random random = new Random(SEED);

    for (int i = 0; i < ITERATIONS; i++) {
      byte[] buffer = new byte[random.nextInt(120)];
      random.nextBytes(buffer);
      assertThat(WindowsBuffers.storageSerial(buffer)).isNotNull();
      assertThat(WindowsBuffers.lowestDisk(buffer)).isNotNull();
      assertThat(Udev.candidates(buffer)).hasSize(2);
      assertThat(Normalise.uuidBytes(buffer, 2, 6) == null || buffer.length == 16).isTrue();
    }
  }

  @Test
  void extentCountThatWouldOverflowIsMissingNotCrash() {
    byte[] buffer = new byte[32];
    buffer[0] = (byte) 0xff;
    buffer[1] = (byte) 0xff;
    buffer[2] = (byte) 0xff;
    buffer[3] = (byte) 0xff;

    assertThat(WindowsBuffers.lowestDisk(buffer).reason()).isEqualTo(Reason.MISSING);
  }
}
