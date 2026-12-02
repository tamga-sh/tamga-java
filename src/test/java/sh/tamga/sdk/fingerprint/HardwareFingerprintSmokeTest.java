package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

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
      if (e.failures().isEmpty()) {
        // Nothing to try here: the error itself says why.
        assertThat(e.reason()).contains(Reason.NOT_ON_THIS_PLATFORM);
      }
      assertThat(e.failures()).allSatisfy(failure -> {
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
  void everySourceYieldsWellFormedValueOrReasonAndNeverThrows() {
    for (Source source : Source.values()) {
      ReadResult result = read(source);

      if (result.isValue()) {
        assertThat(result.failure()).as(source.label()).isNull();
        assertThat(result.value()).as(source.label()).isNotEmpty()
            .matches("[\\x20-\\x7e]+").doesNotStartWith(" ").doesNotEndWith(" ");
      } else {
        SourceFailure failure = result.failure();
        assertThat(failure.source()).as(source.label()).isEqualTo(source);
        assertThat(failure.reason()).as(source.label()).isIn((Object[]) Reason.values());
        if (failure.reason() != Reason.IO_ERROR) {
          assertThat(failure.osErrorCode()).as(source.label()).isEmpty();
        }
      }
    }
  }

  @Test
  void onWindowsWithJnaEverySourceReadsValueExceptDiskWithoutSerial() {
    assumeTrue(Platform.current() == Platform.WINDOWS && jnaPresent());

    // windows-latest returned a value for each of these four sources in every CI run so far; each
    // is asserted because it was observed. boot-disk-serial is separate: hosted Windows virtual
    // machines vary, and some expose a disk descriptor with no serial at all.
    for (Source source : new Source[] {Source.SMBIOS_SYSTEM_UUID, Source.SMBIOS_SERIAL,
        Source.PERMANENT_MAC, Source.OS_MACHINE_ID}) {
      ReadResult result = read(source);
      System.out.println("windows " + source.label() + ": "
          + (result.isValue() ? "value" : result.failure().toString()));
      assertThat(result.isValue()).as(source.label()).isTrue();
    }
    assertThat(HardwareFingerprints.detector(ACCOUNT).detect().source())
        .isEqualTo(Source.SMBIOS_SYSTEM_UUID);
  }

  @Test
  void onWindowsWithJnaTheBootDiskSerialIsValueOrMissingProvenByTheDescriptor()
      throws NativeFailure {
    assumeTrue(Platform.current() == Platform.WINDOWS && jnaPresent());
    WindowsApi api = JnaSupport.windows().api();
    String drive = PlatformReaders.validDrive(System.getenv("SystemDrive"));
    byte[] extents = api.volumeDiskExtents("\\\\.\\" + drive);
    Outcome disk = WindowsBuffers.lowestDisk(extents);
    assertThat(disk.isValue()).as("the system volume has a disk extent").isTrue();
    byte[] descriptor = api.storageDeviceDescriptor(Integer.parseUnsignedInt(disk.value()));
    try {
      long size = u32(descriptor, 4);
      long serialOffset = u32(descriptor, 24);
      long busType = u32(descriptor, 28);
      // Numbers only: structure, never a value.
      System.out.println("windows boot-disk descriptor: extents=" + extents.length + " bytes,"
          + " descriptor=" + descriptor.length + " bytes, Size=" + size + ", SerialNumberOffset="
          + serialOffset + ", BusType=" + busType);

      ReadResult result = read(Source.BOOT_DISK_SERIAL);

      if (result.isValue()) {
        System.out.println("windows boot-disk-serial: value");
        byte[] raw = serialBytes(descriptor, serialOffset);
        try {
          String serial = Normalise.serial(raw);
          assertThat(serial).as("the descriptor holds the serial the reader used").isNotNull();
          String expected = Detector.create(ACCOUNT, Platform.WINDOWS, source -> null)
              .hash(Source.BOOT_DISK_SERIAL, serial);
          HardwareFingerprint detected = HardwareFingerprints.detector(ACCOUNT)
              .sources(Source.BOOT_DISK_SERIAL).detect();
          assertThat(detected.value()).isEqualTo(expected);
        } finally {
          java.util.Arrays.fill(raw, (byte) 0);
        }
      } else {
        System.out.println("windows boot-disk-serial: " + result.failure());
        assertThat(result.failure().reason()).isEqualTo(Reason.MISSING);
        assertThat(serialOffset).as("the descriptor itself says there is no serial").isLessThan(36);
      }
    } finally {
      java.util.Arrays.fill(extents, (byte) 0);
      java.util.Arrays.fill(descriptor, (byte) 0);
    }
  }

  private static long u32(byte[] b, int at) {
    return (b[at] & 0xffL) | (b[at + 1] & 0xffL) << 8 | (b[at + 2] & 0xffL) << 16
        | (b[at + 3] & 0xffL) << 24;
  }

  /** The NUL-terminated bytes at {@code offset}, as a caller who parsed the descriptor itself. */
  private static byte[] serialBytes(byte[] descriptor, long offset) {
    int start = (int) offset;
    int end = start;
    while (end < descriptor.length && descriptor[end] != 0) {
      end++;
    }
    return java.util.Arrays.copyOfRange(descriptor, start, end);
  }

  @Test
  void onMacOsWithJnaThePlatformUuidAndTheSerialAreReadable() {
    assumeTrue(Platform.current() == Platform.MACOS && jnaPresent());

    for (Source source : new Source[] {Source.PLATFORM_UUID, Source.SMBIOS_SERIAL}) {
      ReadResult result = read(source);
      System.out.println("macos " + source.label() + ": "
          + (result.isValue() ? "value" : result.failure().toString()));
      assertThat(result.isValue()).as(source.label()).isTrue();
    }
    assertThat(HardwareFingerprints.detector(ACCOUNT).detect().source())
        .isEqualTo(Source.PLATFORM_UUID);
  }

  @Test
  void onWindowsAndMacOsWithoutJnaNothingIsTriedAndTheErrorNamesTheCoordinates() {
    assumeTrue(jnaAbsent() && (Platform.current() == Platform.WINDOWS
        || Platform.current() == Platform.MACOS));

    assertThatThrownBy(() -> HardwareFingerprints.detector(ACCOUNT).detect())
        .isInstanceOfSatisfying(NoUsableSourceException.class, e -> {
          assertThat(e.failures()).isEmpty();
          assertThat(e.reason()).contains(Reason.NOT_ON_THIS_PLATFORM);
          assertThat(e.hint()).hasValueSatisfying(
              hint -> assertThat(hint).contains("net.java.dev.jna:jna:5.19.1"));
        });
    Source pinned = Platform.current() == Platform.WINDOWS ? Source.PERMANENT_MAC
        : Source.PLATFORM_UUID;
    assertThatThrownBy(() -> HardwareFingerprints.detector(ACCOUNT).sources(pinned).detect())
        .isInstanceOfSatisfying(NoUsableSourceException.class, e -> {
          assertThat(e.failures()).hasSize(1);
          assertThat(e.failures().get(0).hint()).isPresent();
        });
  }

  @Test
  void onWindowsWithJnaNonexistentDeviceIsMissingNotIoError() {
    assumeTrue(Platform.current() == Platform.WINDOWS && jnaPresent());
    WindowsReader reader = new WindowsReader(JnaSupport.windows(), "TamgaNoSuchDevice0");

    ReadResult result = reader.read(Source.BOOT_DISK_SERIAL);

    System.out.println("windows nonexistent device: " + result.failure());
    assertThat(result.failure().reason()).isEqualTo(Reason.MISSING);
  }

  @Test
  void onLinuxNoSourceFailsWithAnythingButIoError() {
    assumeTrue(Platform.current() == Platform.LINUX);

    for (Source source : Source.values()) {
      ReadResult result = read(source);
      if (!result.isValue()) {
        assertThat(result.failure().reason()).as(source.label()).isNotEqualTo(Reason.IO_ERROR);
      }
    }
  }
}
