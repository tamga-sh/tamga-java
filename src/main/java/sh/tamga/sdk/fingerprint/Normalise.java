package sh.tamga.sdk.fingerprint;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Raw bytes or text from the machine to the one canonical spelling a fingerprint is hashed
 * from.
 *
 * <p>Every rule here is <b>ASCII-only and byte-based</b>. Nothing uses {@code String.trim()},
 * {@code strip()}, {@code toLowerCase()} or a regular-expression class: those are Unicode- or
 * locale-aware, and a Turkish default locale lowercases {@code I} to a dotless {@code i}. Eight
 * SDKs must produce the same string from the same bytes.
 *
 * <p>Each method returns {@code null} for {@code missing}. The placeholder gate is separate
 * ({@link Outcome#gated}).
 */
final class Normalise {

  private static final char[] HEX = "0123456789abcdef".toCharArray();

  private Normalise() {
  }

  /** Serial: trim ASCII whitespace, then every byte must be {@code 0x20}-{@code 0x7E}. */
  static String serial(byte[] raw) {
    int[] range = trim(raw);
    if (range[0] == range[1]) {
      return null;
    }
    for (int i = range[0]; i < range[1]; i++) {
      if (raw[i] < 0x20 || raw[i] > 0x7e) {
        return null;
      }
    }
    return new String(raw, range[0], range[1] - range[0], StandardCharsets.US_ASCII);
  }

  /** Machine id or GUID: as a serial, then folded to lowercase over {@code A}-{@code Z} only. */
  static String machineId(byte[] raw) {
    String serial = serial(raw);
    if (serial == null) {
      return null;
    }
    char[] chars = serial.toCharArray();
    for (int i = 0; i < chars.length; i++) {
      if (chars[i] >= 'A' && chars[i] <= 'Z') {
        chars[i] = (char) (chars[i] + 32);
      }
    }
    return new String(chars);
  }

  /** UUID text from sysfs or IOKit: trim, exactly {@code 8-4-4-4-12} hex digits, lowercase. */
  static String uuidText(byte[] raw) {
    int[] range = trim(raw);
    if (range[1] - range[0] != 36) {
      return null;
    }
    char[] out = new char[36];
    for (int i = 0; i < 36; i++) {
      byte b = raw[range[0] + i];
      boolean dash = i == 8 || i == 13 || i == 18 || i == 23;
      if (dash) {
        if (b != '-') {
          return null;
        }
        out[i] = '-';
      } else {
        int digit = hexDigit(b);
        if (digit < 0) {
          return null;
        }
        out[i] = HEX[digit];
      }
    }
    return new String(out);
  }

  /**
   * Raw SMBIOS UUID bytes. From SMBIOS 2.6 on (compared as a tuple, so 3.0 swaps) the first three
   * fields are little-endian and are swapped; before that the bytes are already RFC 4122 order.
   */
  static String uuidBytes(byte[] raw, int major, int minor) {
    if (raw.length != 16) {
      return null;
    }
    byte[] b = raw.clone();
    try {
      if (major > 2 || major == 2 && minor >= 6) {
        swap(b, 0, 3);
        swap(b, 1, 2);
        swap(b, 4, 5);
        swap(b, 6, 7);
      }
      StringBuilder out = new StringBuilder(36);
      for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
          out.append('-');
        }
        out.append(HEX[(b[i] >> 4) & 0xf]).append(HEX[b[i] & 0xf]);
      }
      return out.toString();
    } finally {
      Arrays.fill(b, (byte) 0);
    }
  }

  /** MAC text from sysfs: trim, six groups of two hex digits joined by colons, lowercase. */
  static String macText(byte[] raw) {
    int[] range = trim(raw);
    if (range[1] - range[0] != 17) {
      return null;
    }
    char[] out = new char[17];
    for (int i = 0; i < 17; i++) {
      byte b = raw[range[0] + i];
      if (i % 3 == 2) {
        if (b != ':') {
          return null;
        }
        out[i] = ':';
      } else {
        int digit = hexDigit(b);
        if (digit < 0) {
          return null;
        }
        out[i] = HEX[digit];
      }
    }
    return new String(out);
  }

  /** MAC from exactly six bytes. */
  static String macBytes(byte[] raw) {
    if (raw.length != 6) {
      return null;
    }
    StringBuilder out = new StringBuilder(17);
    for (int i = 0; i < 6; i++) {
      if (i > 0) {
        out.append(':');
      }
      out.append(HEX[(raw[i] >> 4) & 0xf]).append(HEX[raw[i] & 0xf]);
    }
    return out.toString();
  }

  /**
   * The bytes of a Java string that came from the OS as text, or {@code null} when any character is
   * not ASCII. A non-ASCII character is a byte outside {@code 0x20}-{@code 0x7E} and so
   * {@code missing} anyway; refusing it here also stops {@code String.getBytes} from replacing a
   * lone surrogate with {@code ?}, which would turn invalid text into a plausible value.
   */
  static byte[] asciiBytes(String text) {
    byte[] out = new byte[text.length()];
    for (int i = 0; i < out.length; i++) {
      char c = text.charAt(i);
      if (c > 0x7f) {
        Arrays.fill(out, (byte) 0);
        return null;
      }
      out[i] = (byte) c;
    }
    return out;
  }

  private static void swap(byte[] b, int i, int j) {
    byte t = b[i];
    b[i] = b[j];
    b[j] = t;
  }

  private static int hexDigit(byte b) {
    if (b >= '0' && b <= '9') {
      return b - '0';
    }
    if (b >= 'a' && b <= 'f') {
      return b - 'a' + 10;
    }
    if (b >= 'A' && b <= 'F') {
      return b - 'A' + 10;
    }
    return -1;
  }

  /** The {@code [start, end)} of {@code raw} without leading and trailing ASCII whitespace. */
  static int[] trim(byte[] raw) {
    int start = 0;
    int end = raw.length;
    while (start < end && isWhitespace(raw[start])) {
      start++;
    }
    while (end > start && isWhitespace(raw[end - 1])) {
      end--;
    }
    return new int[] {start, end};
  }

  private static boolean isWhitespace(byte b) {
    // space, \t, \n, \v (0x0b), \f (0x0c), \r
    return b == ' ' || b >= 0x09 && b <= 0x0d;
  }
}
