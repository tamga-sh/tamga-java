package sh.tamga.sdk.fingerprint;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Walks an SMBIOS structure table for the system UUID, the system serial and the baseboard serial.
 *
 * <p>The firmware's lengths are never trusted: every offset is checked against the table before it
 * is read, and a table that lies about itself ends the walk with the fields found so far, never an
 * exception. The first structure of type 1 and the first of type 2 are used; if the first is
 * unusable there is no fall-through to a later one.
 */
final class Smbios {

  private static final int RAW_HEADER = 8;
  private static final int TYPE_SYSTEM = 1;
  private static final int TYPE_BOARD = 2;
  private static final int TYPE_END = 127;
  private static final int MIN_STRUCTURE = 4;
  private static final int UUID_OFFSET = 0x08;
  private static final int UUID_END = 0x18;
  private static final int SERIAL_INDEX_OFFSET = 0x07;

  private Smbios() {
  }

  /** The three results of one walk, each already through the placeholder gate. */
  static final class Fields {
    private final Outcome systemUuid;
    private final Outcome systemSerial;
    private final Outcome boardSerial;

    Fields(Outcome systemUuid, Outcome systemSerial, Outcome boardSerial) {
      this.systemUuid = systemUuid;
      this.systemSerial = systemSerial;
      this.boardSerial = boardSerial;
    }

    static Fields allMissing() {
      Outcome missing = Outcome.ofReason(Reason.MISSING);
      return new Fields(missing, missing, missing);
    }

    static Fields all(Outcome outcome) {
      return new Fields(outcome, outcome, outcome);
    }

    Outcome systemUuid() {
      return systemUuid;
    }

    Outcome systemSerial() {
      return systemSerial;
    }

    Outcome boardSerial() {
      return boardSerial;
    }
  }

  /**
   * Interprets the buffer {@code GetSystemFirmwareTable('RSMB')} returns: byte 1 is the major and
   * byte 2 the minor version, bytes 4-7 the table {@code Length} (little-endian, unsigned), then
   * the table. Bytes beyond {@code Length} are never read, and a {@code Length} past the end is
   * clamped. Bytes 0 and 3 are ignored. A buffer under 8 bytes is {@code missing} throughout.
   */
  static Fields parseRaw(byte[] raw) {
    if (raw.length < RAW_HEADER) {
      return Fields.allMissing();
    }
    int major = raw[1] & 0xff;
    int minor = raw[2] & 0xff;
    long length = (raw[4] & 0xffL) | (raw[5] & 0xffL) << 8 | (raw[6] & 0xffL) << 16
        | (raw[7] & 0xffL) << 24;
    int present = raw.length - RAW_HEADER;
    int bounded = (int) Math.min(length, present);
    byte[] table = Arrays.copyOfRange(raw, RAW_HEADER, RAW_HEADER + bounded);
    try {
      return walk(major, minor, table);
    } finally {
      Arrays.fill(table, (byte) 0);
    }
  }

  /** Walks a bare structure table. */
  static Fields walk(int major, int minor, byte[] table) {
    Outcome uuid = Outcome.ofReason(Reason.MISSING);
    Outcome system = uuid;
    Outcome board = uuid;
    boolean sawSystem = false;
    boolean sawBoard = false;
    int n = table.length;
    int p = 0;
    while (p + MIN_STRUCTURE <= n) {
      int type = table[p] & 0xff;
      int length = table[p + 1] & 0xff;
      if (length < MIN_STRUCTURE || p + length > n) {
        break;
      }
      int end = doubleNul(table, p + length);
      if (end < 0 || type == TYPE_END) {
        break;
      }
      if (type == TYPE_SYSTEM && !sawSystem) {
        sawSystem = true;
        if (length >= UUID_END) {
          byte[] raw = Arrays.copyOfRange(table, p + UUID_OFFSET, p + UUID_END);
          try {
            uuid = Outcome.gated(Normalise.uuidBytes(raw, major, minor));
          } finally {
            Arrays.fill(raw, (byte) 0);
          }
        }
        system = serialField(table, p, length, end);
      } else if (type == TYPE_BOARD && !sawBoard) {
        sawBoard = true;
        board = serialField(table, p, length, end);
      }
      p = end + 2;
    }
    return new Fields(uuid, system, board);
  }

  /** The index of the first NUL of the first double NUL at or after {@code from}, or -1. */
  private static int doubleNul(byte[] table, int from) {
    for (int i = from; i + 1 < table.length; i++) {
      if (table[i] == 0 && table[i + 1] == 0) {
        return i;
      }
    }
    return -1;
  }

  private static Outcome serialField(byte[] table, int p, int length, int stringsEnd) {
    if (length < SERIAL_INDEX_OFFSET + 1) {
      return Outcome.ofReason(Reason.MISSING);
    }
    int index = table[p + SERIAL_INDEX_OFFSET] & 0xff;
    List<byte[]> strings = strings(table, p + length, stringsEnd);
    if (index == 0 || index > strings.size()) {
      for (byte[] string : strings) {
        Arrays.fill(string, (byte) 0);
      }
      return Outcome.ofReason(Reason.MISSING);
    }
    try {
      return Outcome.gated(Normalise.serial(strings.get(index - 1)));
    } finally {
      for (byte[] string : strings) {
        Arrays.fill(string, (byte) 0);
      }
    }
  }

  /** The strings in {@code [from, to)}, split on NUL; an empty range is no strings. */
  private static List<byte[]> strings(byte[] table, int from, int to) {
    List<byte[]> out = new ArrayList<>();
    if (to <= from) {
      return out;
    }
    int start = from;
    for (int i = from; i <= to; i++) {
      if (i == to || table[i] == 0) {
        out.add(Arrays.copyOfRange(table, start, i));
        start = i + 1;
      }
    }
    return out;
  }
}
