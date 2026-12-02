package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

/** The small public types: labels, lookups, platform detection and reader selection. */
class ModelTest {

  private static void consume(Object value) {
    assertThat(value).isNotNull();
  }

  @Test
  void sourceLabelsAreTheWireStringsAndRoundTrip() {
    for (Source source : Source.values()) {
      assertThat(Source.fromLabel(source.label())).isEqualTo(source);
    }
    assertThat(Arrays.stream(Source.values()).map(Source::label)).containsExactly(
        "smbios-system-uuid", "smbios-serial", "platform-uuid", "boot-disk-serial",
        "permanent-mac", "os-machine-id");
    assertThatThrownBy(() -> consume(Source.fromLabel("disk")))
        .isInstanceOf(IllegalArgumentException.class).hasMessageNotContaining("disk");
  }

  @Test
  void strengthsAndReasonsAreTheWireStrings() {
    assertThat(Arrays.stream(Strength.values()).map(Strength::label))
        .containsExactly("hardware", "hardware-weak", "os-install");
    assertThat(Arrays.stream(Reason.values()).map(Reason::label)).containsExactly(
        "not-on-this-platform", "permission-denied", "missing", "placeholder", "io-error");
    assertThat(Source.PERMANENT_MAC.strength()).isEqualTo(Strength.HARDWARE_WEAK);
    assertThat(Source.OS_MACHINE_ID.strength()).isEqualTo(Strength.OS_INSTALL);
  }

  @Test
  void platformsAreRecognisedFromTheSystemProperties() {
    assertThat(Platform.detect("Windows 11", "OpenJDK", "Eclipse")).isEqualTo(Platform.WINDOWS);
    assertThat(Platform.detect("Mac OS X", "OpenJDK", "Eclipse")).isEqualTo(Platform.MACOS);
    assertThat(Platform.detect("Darwin", "OpenJDK", "Eclipse")).isEqualTo(Platform.MACOS);
    assertThat(Platform.detect("Linux", "OpenJDK", "Eclipse")).isEqualTo(Platform.LINUX);
    assertThat(Platform.detect("Linux", "Dalvik", "The Android Project"))
        .isEqualTo(Platform.ANDROID);
    assertThat(Platform.detect("Linux", "OpenJDK", "The Android Project"))
        .isEqualTo(Platform.ANDROID);
    assertThat(Platform.detect("FreeBSD", "OpenJDK", "Eclipse")).isEqualTo(Platform.OTHER);
    assertThat(Platform.detect(null, null, null)).isEqualTo(Platform.OTHER);
    assertThat(Platform.current()).isNotNull();
  }

  @Test
  void theImplementedSourcesPerPlatformAreTheContractsList() {
    assertThat(sourcesOf(Platform.WINDOWS)).containsExactly(Source.SMBIOS_SYSTEM_UUID,
        Source.SMBIOS_SERIAL, Source.BOOT_DISK_SERIAL, Source.PERMANENT_MAC,
        Source.OS_MACHINE_ID);
    assertThat(sourcesOf(Platform.MACOS)).containsExactlyInAnyOrder(Source.PLATFORM_UUID,
        Source.SMBIOS_SERIAL);
    assertThat(sourcesOf(Platform.LINUX)).containsExactly(Source.SMBIOS_SYSTEM_UUID,
        Source.SMBIOS_SERIAL, Source.BOOT_DISK_SERIAL, Source.PERMANENT_MAC,
        Source.OS_MACHINE_ID);
    assertThat(sourcesOf(Platform.ANDROID)).containsExactly(Source.OS_MACHINE_ID);
    assertThat(sourcesOf(Platform.OTHER)).isEmpty();
  }

  private static java.util.List<Source> sourcesOf(Platform platform) {
    return Arrays.stream(Source.values()).filter(platform::implementsSource)
        .collect(java.util.stream.Collectors.toList());
  }

  @Test
  void everyPlatformGetsReaderAndAnUnrecognisedOneHasNothing() {
    for (Platform platform : Platform.values()) {
      PlatformReader reader = PlatformReaders.forPlatform(platform, null);
      assertThat(reader).isNotNull();
      for (Source source : Source.values()) {
        if (!platform.implementsSource(source)) {
          assertThat(reader.read(source).failure().reason())
              .isEqualTo(Reason.NOT_ON_THIS_PLATFORM);
        }
      }
    }
  }

  @Test
  void theSystemDriveFromTheEnvironmentIsOnlyUsedWhenItIsLetterAndColon() {
    assertThat(PlatformReaders.validDrive("D:")).isEqualTo("D:");
    assertThat(PlatformReaders.validDrive("c:")).isEqualTo("c:");
    for (String bad : new String[] {null, "", "C", "C:\\", "CC:", "..\\x:", "C: ", "1:"}) {
      assertThat(PlatformReaders.validDrive(bad)).as(String.valueOf(bad)).isEqualTo("C:");
    }
  }

  @Test
  void equalityNeedsTheSameValueAndTheSameSource() {
    HardwareFingerprint base = new HardwareFingerprint("a".repeat(64), Source.BOOT_DISK_SERIAL);

    assertThat(base).isEqualTo(base);
    assertThat(base).isEqualTo(new HardwareFingerprint("a".repeat(64), Source.BOOT_DISK_SERIAL));
    assertThat(base).isNotEqualTo(new HardwareFingerprint("a".repeat(64), Source.PERMANENT_MAC));
    assertThat(base).isNotEqualTo(new HardwareFingerprint("b".repeat(64), Source.BOOT_DISK_SERIAL));
    assertThat(base).isNotEqualTo("not a fingerprint");
  }

  @Test
  void failuresAndTheEmptyErrorFormatWithoutValues() {
    SourceFailure plain = SourceFailure.of(Source.PERMANENT_MAC, Reason.MISSING);
    SourceFailure hinted = SourceFailure.notOnThisPlatform(Source.BOOT_DISK_SERIAL, "add jna");

    assertThat(plain.toString()).isEqualTo("permanent-mac: missing");
    assertThat(plain.osErrorCode()).isEmpty();
    assertThat(plain.hint()).isEmpty();
    assertThat(hinted.toString()).isEqualTo("boot-disk-serial: not-on-this-platform - add jna");
    assertThat(new NoUsableSourceException(java.util.Collections.emptyList()).getMessage())
        .contains("not-on-this-platform");
  }

  @Test
  void detectorsRefuseNullPins() {
    Detector detector = HardwareFingerprints.detector("0b9d2f3e-5c61-4a7e-9d84-2f1c7a6b3e90");

    assertThatThrownBy(() -> consume(detector.sources((Source[]) null)))
        .isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> consume(detector.sources((java.util.List<Source>) null)))
        .isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> consume(detector.sources(Source.PERMANENT_MAC, null)))
        .isInstanceOf(NullPointerException.class);
    assertThat(detector.androidContext("ctx")).isNotSameAs(detector);
  }
}
