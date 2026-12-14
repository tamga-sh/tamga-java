package sh.tamga.sdk.offline;

import java.nio.charset.StandardCharsets;

/**
 * The server's free-text rule for the request's text members: non-empty, within a byte bound, not
 * whitespace-only (Unicode {@code White_Space}) and free of Unicode general categories Cc
 * (control), Cf (format: bidi overrides and isolates, zero-width characters, U+FEFF, U+00AD), Zl
 * (U+2028) and Zp (U+2029).
 *
 * <p>The tables are explicit rather than {@link Character#getType(int)}: that answers for the
 * Unicode version of the running JDK (10 on Java 11, 15 on Java 21), and a rule that gives a
 * different answer per JVM would make a request valid on one device and refused by the server
 * from another. The Cf table is Unicode 15.0; when the server's Unicode version moves, regenerate
 * it from {@code UnicodeData.txt} (rows whose category is {@code Cf}).
 */
final class FreeText {

  /** Code points of general category Cf as of Unicode 15.0, inclusive ranges, sorted. */
  private static final int[][] FORMAT = {
    {0x00AD, 0x00AD}, {0x0600, 0x0605}, {0x061C, 0x061C}, {0x06DD, 0x06DD}, {0x070F, 0x070F},
    {0x0890, 0x0891}, {0x08E2, 0x08E2}, {0x180E, 0x180E}, {0x200B, 0x200F}, {0x202A, 0x202E},
    {0x2060, 0x2064}, {0x2066, 0x206F}, {0xFEFF, 0xFEFF}, {0xFFF9, 0xFFFB}, {0x110BD, 0x110BD},
    {0x110CD, 0x110CD}, {0x13430, 0x1343F}, {0x1BCA0, 0x1BCA3}, {0x1D173, 0x1D17A},
    {0xE0001, 0xE0001}, {0xE0020, 0xE007F},
  };

  /** Code points with the Unicode {@code White_Space} property, inclusive ranges, sorted. */
  private static final int[][] WHITE_SPACE = {
    {0x0009, 0x000D}, {0x0020, 0x0020}, {0x0085, 0x0085}, {0x00A0, 0x00A0}, {0x1680, 0x1680},
    {0x2000, 0x200A}, {0x2028, 0x2029}, {0x202F, 0x202F}, {0x205F, 0x205F}, {0x3000, 0x3000},
  };

  private FreeText() {
  }

  /** Whether {@code value} satisfies the rule and is at most {@code maxBytes} UTF-8 bytes. */
  static boolean isValid(String value, int maxBytes) {
    if (value == null || value.isEmpty() || !isWellFormed(value)
        || value.getBytes(StandardCharsets.UTF_8).length > maxBytes) {
      return false;
    }
    boolean onlyWhiteSpace = true;
    for (int i = 0; i < value.length(); ) {
      int codePoint = value.codePointAt(i);
      i += Character.charCount(codePoint);
      if (isForbidden(codePoint)) {
        return false;
      }
      if (!isWhiteSpace(codePoint)) {
        onlyWhiteSpace = false;
      }
    }
    return !onlyWhiteSpace;
  }

  /** Whether {@code value} has no unpaired surrogate, so it encodes to UTF-8 without loss. */
  static boolean isWellFormed(String value) {
    for (int i = 0; i < value.length(); ) {
      int codePoint = value.codePointAt(i);
      if (codePoint >= Character.MIN_SURROGATE && codePoint <= Character.MAX_SURROGATE) {
        return false;
      }
      i += Character.charCount(codePoint);
    }
    return true;
  }

  /** Whether {@code codePoint} is in Cc, Cf, Zl or Zp. */
  static boolean isForbidden(int codePoint) {
    return codePoint <= 0x1F || (codePoint >= 0x7F && codePoint <= 0x9F)
        || codePoint == 0x2028 || codePoint == 0x2029 || inRanges(FORMAT, codePoint);
  }

  /** Whether {@code codePoint} has the Unicode {@code White_Space} property. */
  static boolean isWhiteSpace(int codePoint) {
    return inRanges(WHITE_SPACE, codePoint);
  }

  private static boolean inRanges(int[][] ranges, int codePoint) {
    for (int[] range : ranges) {
      if (codePoint >= range[0] && codePoint <= range[1]) {
        return true;
      }
    }
    return false;
  }
}
