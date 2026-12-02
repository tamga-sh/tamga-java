package sh.tamga.sdk.fingerprint;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/**
 * Interprets the raw buffers the Windows calls return. Plain Java, so it runs and is tested on
 * every operating system; nothing here trusts a length the buffer reports about itself.
 */
final class WindowsBuffers {

  private static final int DESCRIPTOR_HEADER = 36;
  private static final int SERIAL_OFFSET_FIELD = 24;
  private static final int EXTENTS_HEADER = 8;
  private static final int EXTENT_SIZE = 24;
  private static final int IF_TYPE_ETHERNET = 6;
  private static final int IF_TYPE_IEEE80211 = 71;
  private static final int MAC_LENGTH = 6;

  private WindowsBuffers() {
  }

  /**
   * The serial in a {@code STORAGE_DEVICE_DESCRIPTOR}: the NUL-terminated string at the
   * {@code SerialNumberOffset} (a u32 at byte 24). An offset of 0, below the 36-byte header or not
   * below the buffer length, an unterminated string, or a short buffer is {@code missing}. The
   * {@code Size} field is not consulted. ATA serials that come back byte-pair swapped are kept
   * exactly as returned.
   */
  static Outcome storageSerial(byte[] buffer) {
    if (buffer.length < DESCRIPTOR_HEADER) {
      return Outcome.ofReason(Reason.MISSING);
    }
    long offset = u32(buffer, SERIAL_OFFSET_FIELD);
    if (offset == 0 || offset < DESCRIPTOR_HEADER || offset >= buffer.length) {
      return Outcome.ofReason(Reason.MISSING);
    }
    int start = (int) offset;
    int end = start;
    while (end < buffer.length && buffer[end] != 0) {
      end++;
    }
    if (end == buffer.length) {
      return Outcome.ofReason(Reason.MISSING);
    }
    byte[] raw = Arrays.copyOfRange(buffer, start, end);
    try {
      return Outcome.gated(Normalise.serial(raw));
    } finally {
      Arrays.fill(raw, (byte) 0);
    }
  }

  /**
   * The lowest disk number, as an unsigned 32-bit value rendered in decimal, among the counted
   * extents of a {@code VOLUME_DISK_EXTENTS} buffer. A count of 0, or a count whose extents do not
   * fit in the buffer (computed without integer overflow), is {@code missing}.
   */
  static Outcome lowestDisk(byte[] buffer) {
    if (buffer.length < EXTENTS_HEADER) {
      return Outcome.ofReason(Reason.MISSING);
    }
    long count = u32(buffer, 0);
    if (count == 0 || EXTENTS_HEADER + EXTENT_SIZE * count > buffer.length) {
      return Outcome.ofReason(Reason.MISSING);
    }
    long lowest = Long.MAX_VALUE;
    for (int i = 0; i < count; i++) {
      lowest = Math.min(lowest, u32(buffer, EXTENTS_HEADER + EXTENT_SIZE * i));
    }
    return Outcome.ofValue(Long.toString(lowest));
  }

  /**
   * The permanent MAC among the adapters: only {@code IfType} Ethernet (6) and IEEE 802.11 (71),
   * only a six-byte address that is neither all-zero nor broadcast, then the adapter whose
   * {@code AdapterName} sorts first bytewise. Never {@code IfIndex}, which is not stable across
   * reboots. A virtual Ethernet adapter reports type 6 and may be selected; the source is
   * {@code hardware-weak} for that reason.
   */
  static Outcome adapterMac(List<WindowsApi.Adapter> adapters) {
    List<WindowsApi.Adapter> candidates = new ArrayList<>();
    for (WindowsApi.Adapter adapter : adapters) {
      boolean type = adapter.ifType() == IF_TYPE_ETHERNET
          || adapter.ifType() == IF_TYPE_IEEE80211;
      byte[] address = adapter.physicalAddress();
      if (type && address.length == MAC_LENGTH && !allSame(address, (byte) 0)
          && !allSame(address, (byte) 0xff)) {
        candidates.add(adapter);
      }
      Arrays.fill(address, (byte) 0);
    }
    if (candidates.isEmpty()) {
      return Outcome.ofReason(Reason.MISSING);
    }
    candidates.sort(Comparator.comparing(a -> a.adapterName().getBytes(StandardCharsets.UTF_8),
        Arrays::compareUnsigned));
    byte[] address = candidates.get(0).physicalAddress();
    try {
      return Outcome.gated(Normalise.macBytes(address));
    } finally {
      Arrays.fill(address, (byte) 0);
    }
  }

  private static boolean allSame(byte[] bytes, byte value) {
    for (byte b : bytes) {
      if (b != value) {
        return false;
      }
    }
    return true;
  }

  private static long u32(byte[] b, int at) {
    return (b[at] & 0xffL) | (b[at + 1] & 0xffL) << 8 | (b[at + 2] & 0xffL) << 16
        | (b[at + 3] & 0xffL) << 24;
  }
}
