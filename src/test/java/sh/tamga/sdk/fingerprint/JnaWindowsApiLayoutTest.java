package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The adapter-record walker against a buffer laid out as MSDN documents
 * {@code IP_ADAPTER_ADDRESSES_LH}, for the running pointer size, names inside the buffer as the OS
 * writes them. It needs JNA but not Windows, so it runs on every leg that has JNA. It pins the
 * walker to the documented layout and to its bounds checks; that the layout is the one the OS
 * really writes is proved by a Windows run, which the smoke test asserts.
 */
class JnaWindowsApiLayoutTest {

  private static final int PHYSICAL_ADDRESS_FIELDS = 9;
  private static final int NAME_SLOT = 32;

  private static boolean jnaPresent() {
    return "present".equals(System.getProperty("tamga.test.jna"));
  }

  private static int recordSize(int pointerSize) {
    return 8 + PHYSICAL_ADDRESS_FIELDS * pointerSize + 8 + 16;
  }

  /**
   * A buffer of {@code names.length} records followed by one name slot each, chained through Next,
   * every record carrying its real Length.
   */
  private static Memory chain(int pointerSize, String... names) {
    int recordSize = recordSize(pointerSize);
    Memory buffer = new Memory((long) names.length * (recordSize + NAME_SLOT));
    buffer.clear();
    long namesStart = (long) names.length * recordSize;
    for (int i = 0; i < names.length; i++) {
      long at = (long) i * recordSize;
      byte[] name = (names[i] + "\0").getBytes(StandardCharsets.US_ASCII);
      buffer.write(namesStart + (long) i * NAME_SLOT, name, 0, name.length);
      buffer.setInt(at, recordSize);
      buffer.setPointer(at + 8 + pointerSize, buffer.share(namesStart + (long) i * NAME_SLOT));
      if (i + 1 < names.length) {
        buffer.setPointer(at + 8, buffer.share((long) (i + 1) * recordSize));
      }
      long physical = at + 8 + (long) PHYSICAL_ADDRESS_FIELDS * pointerSize;
      for (int b = 0; b < 6; b++) {
        buffer.setByte(physical + b, (byte) (i == 0 && b == 5 ? 1 : b == 0 ? 2 : 0));
      }
      buffer.setInt(physical + 8, 6);
      buffer.setInt(physical + 20, i == 1 ? 71 : 6);
    }
    return buffer;
  }

  private static List<WindowsApi.Adapter> walk(Memory buffer) {
    return JnaWindowsApi.walkAdapters(buffer, buffer.size(), Native.POINTER_SIZE);
  }

  @Test
  void walksChainOfRecordsAtTheDocumentedOffsets() {
    assumeTrue(jnaPresent());
    Memory buffer = chain(Native.POINTER_SIZE, "{AAAA-1}", "{BBBB-2}");

    List<WindowsApi.Adapter> adapters = walk(buffer);

    assertThat(adapters).extracting(WindowsApi.Adapter::adapterName)
        .containsExactly("{AAAA-1}", "{BBBB-2}");
    assertThat(adapters).extracting(WindowsApi.Adapter::ifType).containsExactly(6, 71);
    assertThat(adapters.get(0).physicalAddress()).containsExactly(2, 0, 0, 0, 0, 1);
    assertThat(WindowsBuffers.adapterMac(adapters).value()).isEqualTo("02:00:00:00:00:01");
  }

  @Test
  void addressLengthBeyondTheFieldIsClampedNotRead() {
    assumeTrue(jnaPresent());
    int pointerSize = Native.POINTER_SIZE;
    Memory buffer = chain(pointerSize, "{X}");
    buffer.setInt(8 + (long) PHYSICAL_ADDRESS_FIELDS * pointerSize + 8, 4096);

    assertThat(walk(buffer).get(0).physicalAddress()).hasSize(8);
  }

  @Test
  void nextPointerOutsideTheBufferEndsTheWalkWithoutReadingIt() {
    assumeTrue(jnaPresent());
    Memory buffer = chain(Native.POINTER_SIZE, "{A}", "{B}");
    Memory elsewhere = new Memory(256);
    elsewhere.clear();
    buffer.setPointer(8, elsewhere);

    assertThat(walk(buffer)).hasSize(1);
  }

  @Test
  void namePointerOutsideTheBufferSkipsOnlyThatAdapterAndTheWalkContinues() {
    assumeTrue(jnaPresent());
    int pointerSize = Native.POINTER_SIZE;
    Memory buffer = chain(pointerSize, "{FIRST}", "{BAD}", "{LAST}");
    Memory outside = new Memory(16);
    outside.write(0, new byte[] {'o', 0}, 0, 2);
    buffer.setPointer((long) recordSize(pointerSize) + 8 + pointerSize, outside);

    assertThat(walk(buffer)).extracting(WindowsApi.Adapter::adapterName)
        .containsExactly("{FIRST}", "{LAST}");
  }

  @Test
  void nameWithoutTerminatorBeforeTheBufferEndSkipsThatAdapterAndKeepsTheOthers() {
    assumeTrue(jnaPresent());
    int pointerSize = Native.POINTER_SIZE;
    Memory buffer = chain(pointerSize, "{A}", "{B}");
    long lastName = 2L * recordSize(pointerSize) + NAME_SLOT;
    for (long i = lastName; i < buffer.size(); i++) {
      buffer.setByte(i, (byte) 'x');
    }

    assertThat(walk(buffer)).extracting(WindowsApi.Adapter::adapterName).containsExactly("{A}");
  }

  @Test
  void nameWithHighBitByteSkipsThatAdapter() {
    assumeTrue(jnaPresent());
    int pointerSize = Native.POINTER_SIZE;
    Memory buffer = chain(pointerSize, "{A}");
    buffer.setByte(recordSize(pointerSize), (byte) 0xe9);

    assertThat(walk(buffer)).isEmpty();
  }

  @Test
  void recordWhoseLengthDoesNotFitOrIsTooSmallEndsTheWalk() {
    assumeTrue(jnaPresent());
    for (int bad : new int[] {0, 4, Integer.MAX_VALUE, -1}) {
      Memory buffer = chain(Native.POINTER_SIZE, "{A}", "{B}");
      buffer.setInt(0, bad);

      assertThat(walk(buffer)).as("" + bad).isEmpty();
    }
  }

  @Test
  void bufferTooSmallForOneRecordHasNoAdapters() {
    assumeTrue(jnaPresent());
    Memory tiny = new Memory(16);
    tiny.clear();

    assertThat(JnaWindowsApi.walkAdapters(tiny, tiny.size(), Native.POINTER_SIZE)).isEmpty();
  }

  @Test
  void selfPointingNextIsStoppedByTheCapNotFollowedForever() {
    assumeTrue(jnaPresent());
    Memory buffer = chain(Native.POINTER_SIZE, "{A}");
    buffer.setPointer(8, buffer);

    assertThat(walk(buffer)).hasSize(4096);
  }
}
