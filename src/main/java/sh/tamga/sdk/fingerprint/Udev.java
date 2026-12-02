package sh.tamga.sdk.fingerprint;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Pulls a disk serial out of a udev database file ({@code /run/udev/data/b<maj>:<min>}).
 *
 * <p>The file is never decoded as a whole: only the value of the chosen key is judged, byte by
 * byte. Lines end at LF only (a lone CR, VT, FF, NEL, U+2028 or U+2029 does not end one), a line
 * counts only if it starts exactly with {@code E:}, the key is matched exactly, and the value is
 * everything after the first {@code =}. For a repeated key the first line wins.
 */
final class Udev {

  private static final byte[] SERIAL_SHORT = ascii("E:ID_SERIAL_SHORT=");
  private static final byte[] SCSI_SERIAL = ascii("E:ID_SCSI_SERIAL=");

  private Udev() {
  }

  /**
   * The two serial candidates in priority order, {@code ID_SERIAL_SHORT} then
   * {@code ID_SCSI_SERIAL} (priority, not line order). A candidate whose key is absent is
   * {@code null}; one whose value is unusable is the reason.
   */
  static List<Outcome> candidates(byte[] text) {
    List<Outcome> out = new ArrayList<>();
    out.add(candidate(text, SERIAL_SHORT));
    out.add(candidate(text, SCSI_SERIAL));
    return out;
  }

  private static Outcome candidate(byte[] text, byte[] prefix) {
    int lineStart = 0;
    while (lineStart <= text.length) {
      int lineEnd = lineStart;
      while (lineEnd < text.length && text[lineEnd] != '\n') {
        lineEnd++;
      }
      if (startsWith(text, lineStart, lineEnd, prefix)) {
        byte[] value = Arrays.copyOfRange(text, lineStart + prefix.length, lineEnd);
        try {
          return Outcome.gated(Normalise.serial(value));
        } finally {
          Arrays.fill(value, (byte) 0);
        }
      }
      lineStart = lineEnd + 1;
    }
    return null;
  }

  private static boolean startsWith(byte[] text, int from, int to, byte[] prefix) {
    if (to - from < prefix.length) {
      return false;
    }
    for (int i = 0; i < prefix.length; i++) {
      if (text[from + i] != prefix[i]) {
        return false;
      }
    }
    return true;
  }

  private static byte[] ascii(String s) {
    return s.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
  }
}
