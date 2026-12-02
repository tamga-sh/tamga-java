package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.EnumSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Runs on every CI operating system against the real machine. {@code detect()} either returns the
 * same value twice or fails with a reason for every source; it never crashes. Linux runners are
 * unprivileged, so this covers the non-root path.
 *
 * <p>On the Windows and macOS legs, with JNA present, it also asserts what a CI virtual machine is
 * known to have, which is the first real execution of the native readers. Without JNA those
 * platforms must say so, with the coordinates.
 */
class HardwareFingerprintSmokeTest {

  private static final String ACCOUNT = "0b9d2f3e-5c61-4a7e-9d84-2f1c7a6b3e90";

  private static boolean jnaPresent() {
    return "present".equals(System.getProperty("tamga.test.jna"));
  }

  private static boolean jnaAbsent() {
    return "absent".equals(System.getProperty("tamga.test.jna"));
  }

  private static ReadResult read(Source source) {
    return PlatformReaders.forPlatform(Platform.current(), null).read(source);
  }

  @Test
  void detectIsStableOrFailsWithReasonForEverySourceTried() {
    Detector detector = HardwareFingerprints.detector(ACCOUNT).allowOsInstallIds(true);

    HardwareFingerprint first;
    try {
      first = detector.detect();
    } catch (NoUsableSourceException e) {
      assertThat(e.failures()).isNotEmpty().allSatisfy(failure -> {
        assertThat(failure.reason()).isNotNull();
        assertThat(failure.toString()).doesNotContain("\n");
      });
      assertThatThrownBy(detector::detect).isInstanceOf(NoUsableSourceException.class);
      return;
    }
    assertThat(first.value()).matches("[0-9a-f]{64}");
    assertThat(detector.detect()).isEqualTo(first);
  }

  @Test
  void everySourceYieldsValueOrOneOfTheFiveReasonsAndNeverThrows() {
    for (Source source : Source.values()) {
      ReadResult result = read(source);

      assertThat(result.isValue() ^ result.failure() != null).as(source.label()).isTrue();
    }
  }

  @Test
  void onWindowsWithJnaTheNativeReadersWork() {
    assumeTrue(Platform.current() == Platform.WINDOWS && jnaPresent());

    Set<Reason> notExpected = EnumSet.of(Reason.IO_ERROR, Reason.PERMISSION_DENIED,
        Reason.NOT_ON_THIS_PLATFORM);
    for (Source source : new Source[] {Source.SMBIOS_SYSTEM_UUID, Source.SMBIOS_SERIAL,
        Source.BOOT_DISK_SERIAL, Source.PERMANENT_MAC, Source.OS_MACHINE_ID}) {
      ReadResult result = read(source);
      System.out.println("windows " + source.label() + ": "
          + (result.isValue() ? "value" : result.failure().toString()));
      if (!result.isValue()) {
        assertThat(result.failure().reason()).as(source.label()).isNotIn(notExpected);
      }
    }
    assertThat(read(Source.OS_MACHINE_ID).isValue()).isTrue();
    assertThat(read(Source.SMBIOS_SYSTEM_UUID).isValue()).isTrue();
  }

  @Test
  void onMacOsWithJnaThePlatformUuidIsReadable() {
    assumeTrue(Platform.current() == Platform.MACOS && jnaPresent());

    ReadResult uuid = read(Source.PLATFORM_UUID);
    ReadResult serial = read(Source.SMBIOS_SERIAL);

    System.out.println("macos smbios-serial: "
        + (serial.isValue() ? "value" : serial.failure().toString()));
    assertThat(uuid.isValue()).isTrue();
    assertThat(HardwareFingerprints.detector(ACCOUNT).detect().source())
        .isEqualTo(Source.PLATFORM_UUID);
  }

  @Test
  void onWindowsAndMacOsWithoutJnaEveryExistingSourceNamesTheCoordinates() {
    assumeTrue(jnaAbsent() && (Platform.current() == Platform.WINDOWS
        || Platform.current() == Platform.MACOS));

    for (Source source : Source.values()) {
      ReadResult result = read(source);
      if (Platform.current().implementsSource(source)) {
        assertThat(result.failure().reason()).isEqualTo(Reason.NOT_ON_THIS_PLATFORM);
        assertThat(result.failure().hint()).hasValueSatisfying(
            hint -> assertThat(hint).contains("net.java.dev.jna:jna:5.19.1"));
      }
    }
    assertThatThrownBy(() -> HardwareFingerprints.detector(ACCOUNT).detect())
        .isInstanceOf(NoUsableSourceException.class);
  }

  @Test
  void onLinuxNoSourceFailsWithAnIoError() {
    assumeTrue(Platform.current() == Platform.LINUX);

    for (Source source : Source.values()) {
      ReadResult result = read(source);
      if (!result.isValue()) {
        assertThat(result.failure().reason()).as(source.label()).isNotEqualTo(Reason.IO_ERROR);
      }
    }
  }
}
