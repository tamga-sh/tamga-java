package sh.tamga.sdk.fingerprint;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * The filler values firmware vendors ship instead of a real identity. A placeholder is unusable and
 * detection moves on to the next source.
 *
 * <p>Applied to an already-normalised value, comparing the whole value (no substring match, no
 * punctuation tolerance), ASCII case-insensitively for the lists. The repeated-character rule is
 * case-sensitive and counts a single character, but it is a check on characters, so a hyphenated
 * UUID of one repeated digit is not caught by it: only the four listed UUIDs are.
 */
final class Placeholders {

  private static final Set<String> UUIDS = new HashSet<>(Arrays.asList(
      "00000000-0000-0000-0000-000000000000",
      "ffffffff-ffff-ffff-ffff-ffffffffffff",
      "03000200-0400-0500-0006-000700080009",
      "00020003-0004-0005-0006-000700080009"));

  private static final Set<String> STRINGS = new HashSet<>(Arrays.asList(
      "none", "not specified", "not settable", "not applicable", "n/a",
      "default string", "to be filled by o.e.m.",
      "system serial number", "chassis serial number", "base board serial number",
      "0", "123456789", "0123456789"));

  private Placeholders() {
  }

  static boolean isPlaceholder(String normalised) {
    String lower = asciiLower(normalised);
    if (UUIDS.contains(lower) || STRINGS.contains(lower)) {
      return true;
    }
    if (normalised.isEmpty()) {
      return false;
    }
    char first = normalised.charAt(0);
    for (int i = 1; i < normalised.length(); i++) {
      if (normalised.charAt(i) != first) {
        return false;
      }
    }
    return true;
  }

  private static String asciiLower(String s) {
    char[] chars = s.toCharArray();
    for (int i = 0; i < chars.length; i++) {
      if (chars[i] >= 'A' && chars[i] <= 'Z') {
        chars[i] = (char) (chars[i] + 32);
      }
    }
    return new String(chars);
  }
}
