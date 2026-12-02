package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.sun.jna.Memory;
import com.sun.jna.Native;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The adapter-record walker against a buffer laid out as MSDN documents
 * {@code IP_ADAPTER_ADDRESSES_LH}, for both pointer sizes. It needs JNA but not Windows, so it runs
 * on every leg that has JNA. It pins the walker to the documented layout; that the layout is the
 * one the OS really writes is proved only by a Windows run, which the smoke test asserts.
 */
class JnaWindowsApiLayoutTest {

  private static final int PHYSICAL_ADDRESS_FIELDS = 9;

  private static boolean jnaPresent() {
    return "present".equals(System.getProperty("tamga.test.jna"));
  }

  /** Writes one record at {@code at}; returns the offset of its {@code Next} pointer field. */
  private static void record(Memory memory, long at, int pointerSize, Memory name, int ifType,
      byte[] address, Memory next) {
    long physical = at + 8 + (long) PHYSICAL_ADDRESS_FIELDS * pointerSize;
    memory.setPointer(at + 8, next);
    memory.setPointer(at + 8 + pointerSize, name);
    for (int i = 0; i < address.length; i++) {
      memory.setByte(physical + i, address[i]);
    }
    memory.setInt(physical + 8, address.length);
    memory.setInt(physical + 20, ifType);
  }

  private static Memory nulTerminated(String text) {
    byte[] bytes = (text + "\0").getBytes(StandardCharsets.US_ASCII);
    Memory memory = new Memory(bytes.length);
    memory.write(0, bytes, 0, bytes.length);
    return memory;
  }

  @Test
  void walksChainOfRecordsAtTheDocumentedOffsets() {
    assumeTrue(jnaPresent());
    int pointerSize = Native.POINTER_SIZE;
    int recordSize = 8 + 9 * pointerSize + 8 + 16;
    Memory buffer = new Memory(2L * recordSize + 16);
    buffer.clear();
    Memory first = nulTerminated("{AAAA-1}");
    Memory second = nulTerminated("{BBBB-2}");

    record(buffer, 0, pointerSize, first, 6, new byte[] {2, 0, 0, 0, 0, 1}, null);
    Memory secondRecord = (Memory) buffer.share(recordSize);
    record(buffer, recordSize, pointerSize, second, 71, new byte[] {2, 0, 0, 0, 0, 2}, null);
    buffer.setPointer(8, secondRecord);

    List<WindowsApi.Adapter> adapters = JnaWindowsApi.walkAdapters(buffer, pointerSize);

    assertThat(adapters).extracting(WindowsApi.Adapter::adapterName)
        .containsExactly("{AAAA-1}", "{BBBB-2}");
    assertThat(adapters).extracting(WindowsApi.Adapter::ifType).containsExactly(6, 71);
    assertThat(adapters.get(0).physicalAddress()).containsExactly(2, 0, 0, 0, 0, 1);
    assertThat(WindowsBuffers.adapterMac(adapters).value()).isEqualTo("02:00:00:00:00:01");
  }

  @Test
  void anAddressLengthBeyondTheFieldIsClampedNotRead() {
    assumeTrue(jnaPresent());
    int pointerSize = Native.POINTER_SIZE;
    Memory buffer = new Memory(8 + 9L * pointerSize + 8 + 16 + 64);
    buffer.clear();
    Memory name = nulTerminated("{X}");
    record(buffer, 0, pointerSize, name, 6, new byte[] {1, 2, 3, 4, 5, 6, 7, 8}, null);
    buffer.setInt(8 + 9L * pointerSize + 8, 4096);

    List<WindowsApi.Adapter> adapters = JnaWindowsApi.walkAdapters(buffer, pointerSize);

    assertThat(adapters.get(0).physicalAddress()).hasSize(8);
  }
}
