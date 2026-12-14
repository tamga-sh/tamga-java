package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class FreeTextTest {

  private static String cp(int codePoint) {
    return new String(Character.toChars(codePoint));
  }

  @Test
  void everyKnownControlFormatAndSeparatorCharacterIsRefused() {
    int[] forbidden = {
      0x0000, 0x000A, 0x001F, 0x007F, 0x0085, 0x009F, 0x00AD, 0x0600, 0x061C, 0x180E, 0x200B,
      0x200E, 0x200F, 0x202A, 0x202E, 0x2060, 0x2066, 0x2069, 0xFEFF, 0xFFF9, 0x1D173, 0xE0001,
      0xE007F, 0x2028, 0x2029,
    };
    for (int codePoint : forbidden) {
      assertThat(FreeText.isValid("a" + cp(codePoint) + "b", 64))
          .as("U+%04X", codePoint).isFalse();
    }
  }

  @Test
  void ordinaryTextOfOtherScriptsAndPunctuationIsAccepted() {
    int[] allowed = {
      'a', 'Z', '0', ' ', '-', '/', '.', 0x00A0, 0x00AC, 0x00AE, 0x00E9, 0x0416, 0x4E2D, 0x1F600,
      0x2000, 0x200A, 0x2027, 0x202F, 0x2065, 0x2070, 0xFEFE, 0xFF00,
    };
    for (int codePoint : allowed) {
      assertThat(FreeText.isValid("x" + cp(codePoint) + "y", 64))
          .as("U+%04X", codePoint).isTrue();
    }
  }

  @Test
  void theEdgesOfEveryFormatRangeAreForbiddenAndTheirNeighboursFollowTheirOwnCategory() {
    // The ranges that touch another range or a control character are the only neighbours that may
    // also be forbidden; every other neighbour must be allowed.
    int[][] ranges = {
      {0x00AD, 0x00AD}, {0x0600, 0x0605}, {0x061C, 0x061C}, {0x06DD, 0x06DD}, {0x070F, 0x070F},
      {0x0890, 0x0891}, {0x08E2, 0x08E2}, {0x180E, 0x180E}, {0x200B, 0x200F}, {0x202A, 0x202E},
      {0x2060, 0x2064}, {0x2066, 0x206F}, {0xFEFF, 0xFEFF}, {0xFFF9, 0xFFFB}, {0x110BD, 0x110BD},
      {0x110CD, 0x110CD}, {0x13430, 0x1343F}, {0x1BCA0, 0x1BCA3}, {0x1D173, 0x1D17A},
      {0xE0001, 0xE0001}, {0xE0020, 0xE007F},
    };
    for (int[] range : ranges) {
      assertThat(FreeText.isForbidden(range[0])).as("lo U+%04X", range[0]).isTrue();
      assertThat(FreeText.isForbidden(range[1])).as("hi U+%04X", range[1]).isTrue();
      assertThat(FreeText.isForbidden(range[0] - 1) && !touches(ranges, range[0] - 1))
          .as("below U+%04X", range[0]).isFalse();
      assertThat(FreeText.isForbidden(range[1] + 1) && !touches(ranges, range[1] + 1))
          .as("above U+%04X", range[1]).isFalse();
    }
  }

  private static boolean touches(int[][] ranges, int codePoint) {
    for (int[] range : ranges) {
      if (codePoint >= range[0] && codePoint <= range[1]) {
        return true;
      }
    }
    return codePoint == 0x2028 || codePoint == 0x2029;
  }

  @Test
  void whitespaceOnlyEmptyAndOversizeValuesAreRefused() {
    assertThat(FreeText.isValid("", 10)).isFalse();
    assertThat(FreeText.isValid("   ", 10)).isFalse();
    assertThat(FreeText.isValid(cp(0xA0), 10)).isFalse();
    assertThat(FreeText.isValid(cp(0x3000) + cp(0x2003), 10)).isFalse();
    assertThat(FreeText.isValid(null, 10)).isFalse();
    assertThat(FreeText.isValid("abcde", 5)).isTrue();
    assertThat(FreeText.isValid("abcdef", 5)).isFalse();
  }

  @Test
  void theBoundCountsUtf8BytesNotCharacters() {
    assertThat(FreeText.isValid(cp(0xE9) + cp(0xE9), 4)).isTrue();
    assertThat(FreeText.isValid(cp(0xE9) + cp(0xE9) + cp(0xE9), 5)).isFalse();
    assertThat(FreeText.isValid(cp(0x1F600), 4)).isTrue();
    assertThat(FreeText.isValid(cp(0x1F600), 3)).isFalse();
  }

  @Test
  void anUnpairedSurrogateIsRefusedBecauseItCannotBeEncoded() {
    String high = String.valueOf((char) 0xD800);
    String low = String.valueOf((char) 0xDC00);
    assertThat(FreeText.isValid("a" + high + "b", 64)).isFalse();
    assertThat(FreeText.isValid("a" + low, 64)).isFalse();
    assertThat(FreeText.isWellFormed("a" + high + low)).isTrue();
    assertThat(FreeText.isWellFormed(low + high)).isFalse();
  }
}
