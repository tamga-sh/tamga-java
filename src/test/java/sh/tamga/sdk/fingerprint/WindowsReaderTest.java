package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The Windows reader over a fake {@link WindowsApi}: it runs on every OS. */
class WindowsReaderTest {

  private static byte[] rawWithSerial(String serial) {
    byte[] formatted = new byte[0x18];
    formatted[0] = 1;
    formatted[1] = 0x18;
    formatted[7] = 1;
    for (int i = 0; i < 16; i++) {
      formatted[8 + i] = (byte) (0x10 + i);
    }
    byte[] strings = (serial + "\0\0").getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    byte[] raw = new byte[8 + formatted.length + strings.length];
    raw[1] = 3;
    raw[2] = 0;
    int length = formatted.length + strings.length;
    raw[4] = (byte) length;
    System.arraycopy(formatted, 0, raw, 8, formatted.length);
    System.arraycopy(strings, 0, raw, 8 + formatted.length, strings.length);
    return raw;
  }

  private static final class FakeApi implements WindowsApi {
    int firmwareReads;
    byte[] firmware = rawWithSerial("SYS-SERIAL-1");
    NativeFailure firmwareFailure;
    byte[] extents;
    byte[] descriptor;
    NativeFailure volumeFailure;
    List<Adapter> adapters = Collections.emptyList();
    NativeFailure adapterFailure;
    byte[] guid;
    String volumePath;
    Integer diskAsked;

    @Override
    public byte[] rawSmbiosData() throws NativeFailure {
      firmwareReads++;
      if (firmwareFailure != null) {
        throw firmwareFailure;
      }
      return firmware.clone();
    }

    @Override
    public byte[] volumeDiskExtents(String path) throws NativeFailure {
      volumePath = path;
      if (volumeFailure != null) {
        throw volumeFailure;
      }
      return extents.clone();
    }

    @Override
    public byte[] storageDeviceDescriptor(int diskNumber) {
      diskAsked = diskNumber;
      return descriptor.clone();
    }

    @Override
    public List<Adapter> adapters() throws NativeFailure {
      if (adapterFailure != null) {
        throw adapterFailure;
      }
      return adapters;
    }

    @Override
    public byte[] machineGuid() {
      return guid == null ? null : guid.clone();
    }
  }

  private static byte[] extentsOf(long... disks) {
    byte[] b = new byte[8 + 24 * disks.length];
    b[0] = (byte) disks.length;
    for (int i = 0; i < disks.length; i++) {
      b[8 + 24 * i] = (byte) disks[i];
    }
    return b;
  }

  private static byte[] descriptorWithSerial(String serial) {
    byte[] b = new byte[36 + serial.length() + 1];
    b[24] = 36;
    System.arraycopy(serial.getBytes(java.nio.charset.StandardCharsets.US_ASCII), 0, b, 36,
        serial.length());
    return b;
  }

  private static WindowsReader reader(FakeApi api) {
    return new WindowsReader(JnaSupport.Loaded.of(api), "C:");
  }

  @Test
  void theFirmwareTableIsReadOnceForUuidAndSerial() {
    FakeApi api = new FakeApi();
    WindowsReader reader = reader(api);

    ReadResult uuid = reader.read(Source.SMBIOS_SYSTEM_UUID);
    ReadResult serial = reader.read(Source.SMBIOS_SERIAL);

    assertThat(uuid.value()).isEqualTo("13121110-1514-1716-1819-1a1b1c1d1e1f");
    assertThat(serial.value()).isEqualTo("SYS-SERIAL-1");
    assertThat(api.firmwareReads).isEqualTo(1);
  }

  @Test
  void nativeFailureIsOneReasonAndKeepsTheOsErrorCode() {
    FakeApi api = new FakeApi();
    api.firmwareFailure = NativeFailure.windows(1117);

    SourceFailure failure = reader(api).read(Source.SMBIOS_SYSTEM_UUID).failure();

    assertThat(failure.reason()).isEqualTo(Reason.IO_ERROR);
    assertThat(failure.osErrorCode()).hasValue(1117);
    assertThat(failure.toString()).contains("os error 1117");
  }

  @Test
  void accessDeniedAndNotFoundMapToTheirOwnReasons() {
    FakeApi denied = new FakeApi();
    denied.firmwareFailure = NativeFailure.windows(5);
    FakeApi absent = new FakeApi();
    absent.firmwareFailure = NativeFailure.windows(2);
    FakeApi pathAbsent = new FakeApi();
    pathAbsent.firmwareFailure = NativeFailure.windows(3);

    assertThat(reader(denied).read(Source.SMBIOS_SYSTEM_UUID).failure().reason())
        .isEqualTo(Reason.PERMISSION_DENIED);
    assertThat(reader(absent).read(Source.SMBIOS_SYSTEM_UUID).failure().reason())
        .isEqualTo(Reason.MISSING);
    assertThat(reader(pathAbsent).read(Source.SMBIOS_SYSTEM_UUID).failure().reason())
        .isEqualTo(Reason.MISSING);
  }

  @Test
  void failedFirmwareReadFailsEverySmbiosSourceWithTheSameReason() {
    FakeApi api = new FakeApi();
    api.firmwareFailure = NativeFailure.windows(5);
    WindowsReader reader = reader(api);

    assertThat(reader.read(Source.SMBIOS_SYSTEM_UUID).failure().reason())
        .isEqualTo(Reason.PERMISSION_DENIED);
    assertThat(reader.read(Source.SMBIOS_SERIAL).failure().reason())
        .isEqualTo(Reason.PERMISSION_DENIED);
    assertThat(api.firmwareReads).isEqualTo(1);
  }

  @Test
  void theBootDiskSerialComesFromTheLowestDiskOfTheSystemVolume() {
    FakeApi api = new FakeApi();
    api.extents = extentsOf(7, 3, 9);
    api.descriptor = descriptorWithSerial("WD-WX12345678");

    ReadResult result = reader(api).read(Source.BOOT_DISK_SERIAL);

    assertThat(result.value()).isEqualTo("WD-WX12345678");
    assertThat(api.volumePath).isEqualTo("\\\\.\\C:");
    assertThat(api.diskAsked).isEqualTo(3);
  }

  @Test
  void volumeWithoutExtentsIsMissingAndAskedNoDisk() {
    FakeApi api = new FakeApi();
    api.extents = extentsOf();

    assertThat(reader(api).read(Source.BOOT_DISK_SERIAL).failure().reason())
        .isEqualTo(Reason.MISSING);
    assertThat(api.diskAsked).isNull();
  }

  @Test
  void volumeOpenFailureIsReportedWithItsReason() {
    FakeApi api = new FakeApi();
    api.volumeFailure = NativeFailure.windows(5);

    assertThat(reader(api).read(Source.BOOT_DISK_SERIAL).failure().reason())
        .isEqualTo(Reason.PERMISSION_DENIED);
  }

  @Test
  void theMacComesFromTheFirstAdapterByName() {
    FakeApi api = new FakeApi();
    api.adapters = new ArrayList<>(List.of(
        new WindowsApi.Adapter("{BBBB}", 6, new byte[] {2, 0, 0, 0, 0, 2}),
        new WindowsApi.Adapter("{AAAA}", 71, new byte[] {2, 0, 0, 0, 0, 1})));

    assertThat(reader(api).read(Source.PERMANENT_MAC).value()).isEqualTo("02:00:00:00:00:01");
    api.adapterFailure = NativeFailure.windows(87);
    assertThat(reader(api).read(Source.PERMANENT_MAC).failure().osErrorCode()).hasValue(87);
  }

  private static byte[] registryData(String text, boolean terminated) {
    byte[] bytes = (terminated ? text + "\0" : text)
        .getBytes(java.nio.charset.StandardCharsets.UTF_16LE);
    return bytes;
  }

  @Test
  void everyAdapterAddressCopyIsWipedOnceTheReaderIsDone() {
    FakeApi api = new FakeApi();
    WindowsApi.Adapter first = new WindowsApi.Adapter("{BBBB}", 6, new byte[] {2, 0, 0, 0, 0, 2});
    WindowsApi.Adapter second = new WindowsApi.Adapter("{AAAA}", 6, new byte[] {2, 0, 0, 0, 0, 1});
    api.adapters = new ArrayList<>(List.of(first, second));

    assertThat(reader(api).read(Source.PERMANENT_MAC).value()).isEqualTo("02:00:00:00:00:01");

    assertThat(first.physicalAddress()).containsOnly(0);
    assertThat(second.physicalAddress()).containsOnly(0);
  }

  @Test
  void theMachineGuidIsLowercasedAndPlaceholderIsRefused() {
    FakeApi api = new FakeApi();
    api.guid = registryData("  ABCDEF12-3456-7890-ABCD-EF1234567890 ", true);
    assertThat(reader(api).read(Source.OS_MACHINE_ID).value())
        .isEqualTo("abcdef12-3456-7890-abcd-ef1234567890");

    api.guid = registryData("00000000-0000-0000-0000-000000000000", true);
    assertThat(reader(api).read(Source.OS_MACHINE_ID).failure().reason())
        .isEqualTo(Reason.PLACEHOLDER);

    api.guid = null;
    assertThat(reader(api).read(Source.OS_MACHINE_ID).failure().reason())
        .isEqualTo(Reason.MISSING);
    api.guid = registryData("abcdef12-3456-7890-abcd-ef1234567890", false);
    assertThat(reader(api).read(Source.OS_MACHINE_ID).value())
        .isEqualTo("abcdef12-3456-7890-abcd-ef1234567890");
  }

  @Test
  void machineGuidWithNulInvalidTextOrOddLengthIsMissingNeverTruncated() {
    FakeApi api = new FakeApi();
    byte[][] bad = {
        registryData("abcdef12\0-3456-7890-abcd-ef1234567890", true),
        registryData("abcdef12-3456-7890-abcd-ef12345678" + (char) 0xe9 + "90", true),
        {0x61, 0x00, 0x00, (byte) 0xd8, 0x62, 0x00},
        {0x61, 0x00, 0x62},
        registryData("", true),
    };

    for (byte[] raw : bad) {
      api.guid = raw;
      ReadResult result = reader(api).read(Source.OS_MACHINE_ID);
      assertThat(result.failure().reason()).isEqualTo(Reason.MISSING);
    }
  }

  @Test
  void registryTextHandlesEmptyTerminatedAndUnterminatedData() {
    assertThat(WindowsReader.registryText(new byte[0])).isEmpty();
    assertThat(WindowsReader.registryText(new byte[] {0, 0})).isEmpty();
    assertThat(WindowsReader.registryText(new byte[] {'a', 0, 0, 0})).containsExactly('a');
    assertThat(WindowsReader.registryText(new byte[] {'a', 0})).containsExactly('a');
    assertThat(WindowsReader.registryText(new byte[] {'a', 0, 'b', 0, 0, 0}))
        .containsExactly('a', 'b');
    assertThat(WindowsReader.registryText(new byte[] {'a', 0, 0, 0, 'b', 0, 0, 0}))
        .containsExactly('a', 0, 'b');
    assertThat(WindowsReader.registryText(new byte[] {'a', 1})).isNull();
    assertThat(WindowsReader.registryText(new byte[] {'a', 0, 'b'})).isNull();
  }

  @Test
  void noAdapterAtAllIsMissingNotAnIoError() {
    FakeApi api = new FakeApi();

    assertThat(reader(api).read(Source.PERMANENT_MAC).failure().reason())
        .isEqualTo(Reason.MISSING);
  }

  @Test
  void withoutJnaEveryWindowsSourceIsUnavailableWithTheHint() {
    WindowsReader reader = new WindowsReader(JnaSupport.Loaded.absent(), "C:");

    for (Source source : Source.values()) {
      if (source == Source.PLATFORM_UUID) {
        continue;
      }
      SourceFailure failure = reader.read(source).failure();
      assertThat(failure.reason()).as(source.label()).isEqualTo(Reason.NOT_ON_THIS_PLATFORM);
      assertThat(failure.hint()).as(source.label()).hasValueSatisfying(
          hint -> assertThat(hint).contains("net.java.dev.jna:jna:5.19.1"));
    }
  }

  @Test
  void sourceWindowsDoesNotHaveIsUnavailableWithoutHint() {
    SourceFailure failure = reader(new FakeApi()).read(Source.PLATFORM_UUID).failure();

    assertThat(failure.reason()).isEqualTo(Reason.NOT_ON_THIS_PLATFORM);
    assertThat(failure.hint()).isEmpty();
  }
}
