package sh.tamga.sdk.fingerprint;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * An independent classification of a {@code STORAGE_DEVICE_DESCRIPTOR}, written from the contract's
 * rules and not from {@link WindowsBuffers}, {@link Normalise} or {@link Placeholders}: the serial
 * is the NUL-terminated string at the u32 offset in byte 24; the offset must be at least 36 and
 * below the buffer length, the string must end in a NUL inside the buffer, it is trimmed of ASCII
 * whitespace, must not be blank, and every byte must be {@code 0x20}-{@code 0x7E}; then the
 * placeholder list decides between a value and a placeholder.
 *
 * <p>The smoke test uses it to derive what a correct SDK must return for the real descriptor of a
 * hosted runner, and a vector-driven test checks the oracle against the shared vectors.
 */
final class DescriptorOracle {

  /** What a correct SDK returns for a descriptor. */
  enum Kind { VALUE, MISSING, PLACEHOLDER }

  private static final Set<String> LISTED = new HashSet<>(Arrays.asList(
      "none", "not specified", "not settable", "not applicable", "n/a", "default string",
      "to be filled by o.e.m.", "system serial number", "chassis serial number",
      "base board serial number", "0", "123456789", "0123456789"));

  /** The verdict, the serial when there is one (never print it), and the missing condition. */
  static final class Verdict {
    private final Kind kind;
    private final String serial;
    private final String condition;

    Verdict(Kind kind, String serial, String condition) {
      this.kind = kind;
      this.serial = serial;
      this.condition = condition;
    }

    Kind kind() {
      return kind;
    }

    /** The trimmed serial for a value or a placeholder; {@code null} for missing. */
    String serial() {
      return serial;
    }

    /** Why it is missing, in words; {@code null} otherwise. */
    String condition() {
      return condition;
    }
  }

  private DescriptorOracle() {
  }

  static Verdict classify(byte[] descriptor) {
    String missing = missingCondition(descriptor);
    if (missing != null) {
      return new Verdict(Kind.MISSING, null, missing);
    }
    int start = (int) offset(descriptor);
    int end = start;
    while (descriptor[end] != 0) {
      end++;
    }
    while (isAsciiWhitespace(descriptor[start])) {
      start++;
    }
    while (isAsciiWhitespace(descriptor[end - 1])) {
      end--;
    }
    String serial = new String(descriptor, start, end - start, StandardCharsets.US_ASCII);
    return new Verdict(isPlaceholder(serial) ? Kind.PLACEHOLDER : Kind.VALUE, serial, null);
  }

  private static long offset(byte[] d) {
    return (d[24] & 0xffL) | (d[25] & 0xffL) << 8 | (d[26] & 0xffL) << 16 | (d[27] & 0xffL) << 24;
  }

  /** The contract-defined reason there is no serial, or {@code null} when there is one. */
  static String missingCondition(byte[] descriptor) {
    if (descriptor.length < 36) {
      return "buffer-shorter-than-header";
    }
    long offset = offset(descriptor);
    if (offset == 0) {
      return "serial-offset-zero";
    }
    if (offset < 36) {
      return "serial-offset-below-header";
    }
    if (offset >= descriptor.length) {
      return "serial-offset-past-buffer";
    }
    int start = (int) offset;
    int end = start;
    while (end < descriptor.length && descriptor[end] != 0) {
      end++;
    }
    if (end == descriptor.length) {
      return "no-terminator";
    }
    while (start < end && isAsciiWhitespace(descriptor[start])) {
      start++;
    }
    while (end > start && isAsciiWhitespace(descriptor[end - 1])) {
      end--;
    }
    if (start == end) {
      return "blank-after-trim";
    }
    for (int i = start; i < end; i++) {
      if (descriptor[i] < 0x20 || descriptor[i] > 0x7e) {
        return "byte-outside-printable-ascii";
      }
    }
    return null;
  }

  private static boolean isAsciiWhitespace(byte b) {
    return b == ' ' || b == '\t' || b == '\n' || b == 0x0b || b == '\f' || b == '\r';
  }

  private static boolean isPlaceholder(String serial) {
    StringBuilder lower = new StringBuilder();
    for (char c : serial.toCharArray()) {
      lower.append(c >= 'A' && c <= 'Z' ? (char) (c + 32) : c);
    }
    if (LISTED.contains(lower.toString())) {
      return true;
    }
    for (int i = 1; i < serial.length(); i++) {
      if (serial.charAt(i) != serial.charAt(0)) {
        return false;
      }
    }
    return !serial.isEmpty();
  }
}
