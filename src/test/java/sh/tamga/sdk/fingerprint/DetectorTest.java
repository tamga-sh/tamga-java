package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Detector rules that no vector pins: order, pinning, opt-in, and what a caller may not ask. */
class DetectorTest {

  private static final String NS = "0b9d2f3e-5c61-4a7e-9d84-2f1c7a6b3e90";

  /** A reader that answers from a map and records what it was asked, in order. */
  private static final class FakeReader implements PlatformReader {
    private final Map<Source, ReadResult> answers = new HashMap<>();
    private final List<Source> asked = new ArrayList<>();

    FakeReader value(Source source, String value) {
      answers.put(source, ReadResult.ofValue(value));
      return this;
    }

    FakeReader fail(Source source, Reason reason) {
      answers.put(source, ReadResult.ofFailure(source, reason));
      return this;
    }

    @Override
    public ReadResult read(Source source) {
      asked.add(source);
      ReadResult answer = answers.get(source);
      return answer != null ? answer : ReadResult.ofFailure(source, Reason.MISSING);
    }
  }

  private static Detector on(Platform platform, PlatformReader reader) {
    return Detector.create(NS, platform, reader);
  }

  @Test
  void theFirstUsableSourceInTheLinuxDefaultOrderWins() {
    FakeReader reader = new FakeReader().fail(Source.BOOT_DISK_SERIAL, Reason.MISSING)
        .value(Source.PERMANENT_MAC, "aa:bb:cc:dd:ee:ff");

    HardwareFingerprint result = on(Platform.LINUX, reader).detect();

    assertThat(result.source()).isEqualTo(Source.PERMANENT_MAC);
    assertThat(result.strength()).isEqualTo(Strength.HARDWARE_WEAK);
    assertThat(reader.asked).containsExactly(Source.BOOT_DISK_SERIAL, Source.PERMANENT_MAC);
  }

  @Test
  void defaultOrdersFollowThePlatformTable() {
    assertThat(askedOn(Platform.WINDOWS, false)).containsExactly(Source.SMBIOS_SYSTEM_UUID,
        Source.SMBIOS_SERIAL, Source.BOOT_DISK_SERIAL, Source.PERMANENT_MAC);
    assertThat(askedOn(Platform.MACOS, false)).containsExactly(Source.PLATFORM_UUID,
        Source.SMBIOS_SERIAL);
    assertThat(askedOn(Platform.LINUX, false)).containsExactly(Source.BOOT_DISK_SERIAL,
        Source.PERMANENT_MAC);
    assertThat(askedOn(Platform.ANDROID, false)).isEmpty();
  }

  @Test
  void osInstallIdsComeLastAndOnlyOnOptIn() {
    assertThat(askedOn(Platform.LINUX, true)).containsExactly(Source.BOOT_DISK_SERIAL,
        Source.PERMANENT_MAC, Source.OS_MACHINE_ID);
    assertThat(askedOn(Platform.WINDOWS, true)).endsWith(Source.OS_MACHINE_ID);
    assertThat(askedOn(Platform.MACOS, true)).containsExactly(Source.PLATFORM_UUID,
        Source.SMBIOS_SERIAL, Source.OS_MACHINE_ID);
    assertThat(askedOn(Platform.ANDROID, true)).containsExactly(Source.OS_MACHINE_ID);
  }

  private static List<Source> askedOn(Platform platform, boolean allowOs) {
    FakeReader reader = new FakeReader();
    try {
      on(platform, reader).allowOsInstallIds(allowOs).detect();
    } catch (NoUsableSourceException expected) {
      // every source fails in this fake; only the order they were tried in matters
    }
    return reader.asked;
  }

  @Test
  void noUsableSourceListsEverySourceTriedWithItsReasonInOrder() {
    FakeReader reader = new FakeReader().fail(Source.BOOT_DISK_SERIAL, Reason.MISSING)
        .fail(Source.PERMANENT_MAC, Reason.PLACEHOLDER);

    assertThatThrownBy(() -> on(Platform.LINUX, reader).detect())
        .isInstanceOfSatisfying(NoUsableSourceException.class, e -> {
          assertThat(e.failures()).extracting(f -> f.source().label(), f -> f.reason().label())
              .containsExactly(
                  org.assertj.core.groups.Tuple.tuple("boot-disk-serial", "missing"),
                  org.assertj.core.groups.Tuple.tuple("permanent-mac", "placeholder"));
          assertThat(e.getMessage()).contains("boot-disk-serial: missing")
              .contains("permanent-mac: placeholder");
        });
  }

  @Test
  void aPlatformWithNothingToTryReportsAnEmptyListAndTheReasonOnTheError() {
    FakeReader reader = new FakeReader();

    for (boolean allow : new boolean[] {false, true}) {
      assertThatThrownBy(() -> on(Platform.OTHER, reader).allowOsInstallIds(allow).detect())
          .isInstanceOfSatisfying(NoUsableSourceException.class, e -> {
            assertThat(e.failures()).isEmpty();
            assertThat(e.reason()).contains(Reason.NOT_ON_THIS_PLATFORM);
            assertThat(e.getMessage()).contains("not-on-this-platform");
          });
    }
    assertThat(reader.asked).isEmpty();
  }

  @Test
  void androidWithoutTheOptInTriesNothingAndWithItTriesTheOsId() {
    FakeReader reader = new FakeReader();

    assertThatThrownBy(() -> on(Platform.ANDROID, reader).detect())
        .isInstanceOfSatisfying(NoUsableSourceException.class, e ->
            assertThat(e.reason()).contains(Reason.NOT_ON_THIS_PLATFORM));
    assertThat(reader.asked).isEmpty();
    assertThat(askedOn(Platform.ANDROID, true)).containsExactly(Source.OS_MACHINE_ID);
  }

  @Test
  void anErrorThatTriedSourcesCarriesNoWholeErrorReason() {
    FakeReader reader = new FakeReader();

    assertThatThrownBy(() -> on(Platform.LINUX, reader).detect())
        .isInstanceOfSatisfying(NoUsableSourceException.class, e ->
            assertThat(e.reason()).isEmpty());
  }

  @Test
  void anInvalidPinFailsBeforeAnyRead() {
    FakeReader reader = new FakeReader();

    assertThatThrownBy(() -> on(Platform.LINUX, reader).sources(Source.PERMANENT_MAC,
        Source.PERMANENT_MAC).detect()).isInstanceOf(IllegalArgumentException.class);
    assertThat(reader.asked).isEmpty();
  }

  @Test
  void pinningReplacesTheDefaultOrderAndIsUsedVerbatim() {
    FakeReader reader = new FakeReader().value(Source.SMBIOS_SYSTEM_UUID,
        "4c4c4544-0042-3510-8051-b8c04f4a3732");

    HardwareFingerprint result = on(Platform.LINUX, reader)
        .sources(Source.SMBIOS_SYSTEM_UUID, Source.PERMANENT_MAC).detect();

    assertThat(result.source()).isEqualTo(Source.SMBIOS_SYSTEM_UUID);
    assertThat(reader.asked).containsExactly(Source.SMBIOS_SYSTEM_UUID);
  }

  @Test
  void sourceThatDoesNotExistHereIsReportedNotSkipped() {
    PlatformReader reader = source -> ReadResult.ofFailure(source, Reason.NOT_ON_THIS_PLATFORM);

    assertThatThrownBy(() -> on(Platform.LINUX, reader).sources(Source.PLATFORM_UUID).detect())
        .isInstanceOfSatisfying(NoUsableSourceException.class, e ->
            assertThat(e.failures()).hasSize(1));
  }

  @Test
  void pinningAnOsInstallIdWithoutOptInIsRefused() {
    Detector detector = on(Platform.LINUX, new FakeReader()).sources(Source.OS_MACHINE_ID);

    assertThatThrownBy(detector::detect).isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("allowOsInstallIds");
    assertThat(detector.allowOsInstallIds(true).sources(Source.OS_MACHINE_ID).pinnedForTest())
        .containsExactly(Source.OS_MACHINE_ID);
  }

  @Test
  void anEmptyOrRepeatingPinIsRefused() {
    Detector empty = on(Platform.LINUX, new FakeReader()).sources();
    Detector repeated = on(Platform.LINUX, new FakeReader())
        .sources(Source.PERMANENT_MAC, Source.PERMANENT_MAC);

    assertThatThrownBy(empty::detect).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(repeated::detect).isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("permanent-mac");
  }

  @Test
  void configuringReturnsNewDetectorAndLeavesTheOldOneAlone() {
    FakeReader reader = new FakeReader().value(Source.PERMANENT_MAC, "aa:bb:cc:dd:ee:ff");
    Detector base = on(Platform.LINUX, reader);

    Detector pinned = base.sources(Source.PERMANENT_MAC);

    assertThat(pinned).isNotSameAs(base);
    assertThat(base.pinnedForTest()).isNull();
    assertThat(pinned.pinnedForTest()).containsExactly(Source.PERMANENT_MAC);
  }

  @Test
  void theSameMachineGetsTheSameFingerprintAndAnotherAccountGetsAnother() {
    String other = "11111111-2222-4333-8444-555555555555";
    FakeReader reader = new FakeReader().value(Source.BOOT_DISK_SERIAL, "S3Z9NB0K123456A");

    HardwareFingerprint first = on(Platform.LINUX, reader).detect();
    HardwareFingerprint second = on(Platform.LINUX, reader).detect();
    HardwareFingerprint foreign = Detector.create(other, Platform.LINUX, reader).detect();

    assertThat(first.value()).matches("[0-9a-f]{64}").isEqualTo(second.value());
    assertThat(foreign.value()).isNotEqualTo(first.value());
  }

  @Test
  void uuidNamespaceIsAccepted() {
    FakeReader reader = new FakeReader().value(Source.BOOT_DISK_SERIAL, "S3Z9NB0K123456A");
    UUID account = UUID.fromString(NS);

    assertThat(HardwareFingerprints.detector(account).sources(Source.BOOT_DISK_SERIAL))
        .isNotNull();
    assertThat(Detector.create(account.toString(), Platform.LINUX, reader).detect().value())
        .hasSize(64);
  }

  @Test
  void nullAccountIdIsRejected() {
    assertThatThrownBy(() -> HardwareFingerprints.detector((UUID) null))
        .isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> HardwareFingerprints.detector((String) null))
        .isInstanceOf(InvalidNamespaceException.class);
  }

  @Test
  void theResultNeverShowsTheValueOrTheHash() {
    FakeReader reader = new FakeReader().value(Source.BOOT_DISK_SERIAL, "RAWSERIAL-4711");

    HardwareFingerprint result = on(Platform.LINUX, reader).detect();

    assertThat(result.toString()).isEqualTo(
        "HardwareFingerprint{source=boot-disk-serial, strength=hardware}")
        .doesNotContain("RAWSERIAL").doesNotContain(result.value());
    assertThat(result.metadata()).isEqualTo(
        FingerprintMetadata.merge(result, null));
    assertThat(Arrays.asList(Source.values())).extracting(Source::label)
        .contains("os-machine-id");
  }
}
