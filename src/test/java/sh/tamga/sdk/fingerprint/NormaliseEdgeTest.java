package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/** Edges of the normalisers and the gate that the shared vectors do not name. */
class NormaliseEdgeTest {

  private static byte[] ascii(String text) {
    return text.getBytes(StandardCharsets.ISO_8859_1);
  }

  @Test
  void macTextAcceptsEitherCaseAndRejectsAnyOtherSeparatorOrDigit() {
    assertThat(Normalise.macText(ascii("AA:BB:CC:DD:EE:FF"))).isEqualTo("aa:bb:cc:dd:ee:ff");
    assertThat(Normalise.macText(ascii("aa:bb:cc:dd:ee:fg"))).isNull();
    assertThat(Normalise.macText(ascii("aa:bb:cc:dd:ee-ff"))).isNull();
    assertThat(Normalise.macText(ascii("aa-bb-cc-dd-ee-ff"))).isNull();
    assertThat(Normalise.macText(ascii("aa:bb:cc:dd:ee:f"))).isNull();
    assertThat(Normalise.macText(ascii("aa:bb:cc:dd:ee:f/"))).isNull();
    assertThat(Normalise.macText(ascii("aa:bb:cc:dd:ee:f:"))).isNull();
    assertThat(Normalise.macText(ascii("aa:bb:cc:dd:ee:f@"))).isNull();
    assertThat(Normalise.macText(ascii("aa:bb:cc:dd:ee:fG"))).isNull();
  }

  @Test
  void uuidTextAcceptsHexInEitherCaseAndRejectsEverythingElse() {
    assertThat(Normalise.uuidText(ascii("4C4C4544-0042-3510-8039-B7C04F594D32")))
        .isEqualTo("4c4c4544-0042-3510-8039-b7c04f594d32");
    assertThat(Normalise.uuidText(ascii("4c4c4544-0042-3510-8039-b7c04f594d3g"))).isNull();
    assertThat(Normalise.uuidText(ascii("4c4c4544-0042-3510-8039-b7c04f594d3/"))).isNull();
    assertThat(Normalise.uuidText(ascii("4c4c4544_0042-3510-8039-b7c04f594d32"))).isNull();
    assertThat(Normalise.uuidText(ascii("4c4c4544-0042-3510-8039-b7c04f594d:2"))).isNull();
    assertThat(Normalise.uuidText(ascii("4c4c4544-0042-3510-8039-b7c04f594d@2"))).isNull();
  }

  @Test
  void theByteOrderSwapStartsAtSmbiosTwoSixComparedAsTuple() {
    byte[] raw = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    String plain = "00010203-0405-0607-0809-0a0b0c0d0e0f";
    String swapped = "03020100-0504-0706-0809-0a0b0c0d0e0f";

    assertThat(Normalise.uuidBytes(raw, 1, 9)).isEqualTo(plain);
    assertThat(Normalise.uuidBytes(raw, 2, 5)).isEqualTo(plain);
    assertThat(Normalise.uuidBytes(raw, 2, 6)).isEqualTo(swapped);
    assertThat(Normalise.uuidBytes(raw, 2, 255)).isEqualTo(swapped);
    assertThat(Normalise.uuidBytes(raw, 3, 0)).isEqualTo(swapped);
    assertThat(Normalise.uuidBytes(raw, 255, 255)).isEqualTo(swapped);
    assertThat(Normalise.uuidBytes(new byte[15], 3, 0)).isNull();
    assertThat(raw[0]).as("the input is never modified").isZero();
  }

  @Test
  void asciiBytesRefusesAnythingAboveAsciiAndKeepsControlBytesForTheCheckThatFollows() {
    assertThat(Normalise.asciiBytes("abc")).containsExactly('a', 'b', 'c');
    assertThat(Normalise.asciiBytes("a" + (char) 0xe9)).isNull();
    assertThat(Normalise.asciiBytes("a" + (char) 0xd800)).isNull();
    assertThat(Normalise.asciiBytes("a\0b")).containsExactly('a', 0, 'b');
    assertThat(Normalise.serial(Normalise.asciiBytes("a\0b"))).isNull();
    assertThat(Normalise.asciiBytes("")).isEmpty();
  }

  @Test
  void theGateTreatsTheEmptyStringAsNotPlaceholderAndAnyRepeatedCharacterAsOne() {
    assertThat(Placeholders.isPlaceholder("")).isFalse();
    assertThat(Placeholders.isPlaceholder("A")).isTrue();
    assertThat(Placeholders.isPlaceholder("aaaa")).isTrue();
    assertThat(Placeholders.isPlaceholder("aaab")).isFalse();
    assertThat(Placeholders.isPlaceholder("NONE")).isTrue();
    assertThat(Outcome.gated(null).reason()).isEqualTo(Reason.MISSING);
    assertThat(Outcome.gated("0").reason()).isEqualTo(Reason.PLACEHOLDER);
    assertThat(Outcome.gated("real").value()).isEqualTo("real");
  }
}
