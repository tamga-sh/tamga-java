package sh.tamga.sdk.offline;

import java.util.regex.Pattern;

/** Canonical UUID text, as every id in the offline contract is written. */
final class Ids {

  private static final Pattern CANONICAL =
      Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
  private static final Pattern ANY_CASE = Pattern.compile(
      "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");

  private Ids() {
  }

  /** Whether {@code value} is a hyphenated UUID in lower case, the form this SDK emits. */
  static boolean isCanonical(String value) {
    return value != null && CANONICAL.matcher(value).matches();
  }

  /** The lower-case form of a hyphenated UUID in either case, or {@code null} if it is neither. */
  static String normalize(String value) {
    if (value == null || !ANY_CASE.matcher(value).matches()) {
      return null;
    }
    return value.toLowerCase(java.util.Locale.ROOT);
  }
}
