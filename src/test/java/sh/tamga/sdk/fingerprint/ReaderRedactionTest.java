package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The failure paths of the Windows, macOS and Android readers, driven by fakes that carry
 * recognisable raw values. Whatever the readers refuse, no message, string form, cause, suppressed
 * exception or stack trace of what comes out may contain one of them.
 */
class ReaderRedactionTest {

  private static final String NS = "0b9d2f3e-5c61-4a7e-9d84-2f1c7a6b3e90";
  private static final String SERIAL_SECRET = "RAW-SYS-SERIAL-7731";
  private static final String DISK_SECRET = "RAW-DISK-SECRET-4242";
  private static final String GUID_SECRET = "RAW-GUID-SECRET-9090";
  private static final String PLATFORM_SECRET = "RAW-PLATFORM-SECRET-1234";
  private static final String[] SECRETS = {SERIAL_SECRET, DISK_SECRET, GUID_SECRET,
      PLATFORM_SECRET, "7731", "4242", "9090"};

  private static void assertNoRaw(Throwable root) {
    java.util.Set<Throwable> seen = java.util.Collections.newSetFromMap(
        new java.util.IdentityHashMap<>());
    java.util.ArrayDeque<Throwable> queue = new java.util.ArrayDeque<>();
    queue.add(root);
    while (!queue.isEmpty()) {
      Throwable t = queue.poll();
      if (!seen.add(t)) {
        continue;
      }
      StringWriter trace = new StringWriter();
      t.printStackTrace(new PrintWriter(trace));
      for (String secret : SECRETS) {
        assertThat(String.valueOf(t.getMessage())).doesNotContain(secret);
        assertThat(t.toString()).doesNotContain(secret);
        assertThat(trace.toString()).doesNotContain(secret);
      }
      if (t.getCause() != null) {
        queue.add(t.getCause());
      }
      Collections.addAll(queue, t.getSuppressed());
    }
  }

  private static void assertNoRaw(NoUsableSourceException e) {
    assertNoRaw((Throwable) e);
    for (SourceFailure failure : e.failures()) {
      for (String secret : SECRETS) {
        assertThat(failure.toString()).doesNotContain(secret);
        assertThat(failure.hint().orElse("")).doesNotContain(secret);
      }
    }
  }

  /** A Windows whose every buffer is unusable but full of recognisable values. */
  private static class HostileWindows implements WindowsApi {
    @Override
    public byte[] rawSmbiosData() throws NativeFailure {
      byte[] formatted = new byte[0x18];
      formatted[0] = 1;
      formatted[1] = 0x18;
      formatted[7] = 1;
      java.util.Arrays.fill(formatted, 8, 24, (byte) 0xff);
      byte[] strings = ("RAW-SYS" + (char) 1 + "SERIAL-7731\0\0")
          .getBytes(StandardCharsets.ISO_8859_1);
      byte[] raw = new byte[8 + formatted.length + strings.length];
      raw[1] = 3;
      raw[4] = (byte) (formatted.length + strings.length);
      System.arraycopy(formatted, 0, raw, 8, formatted.length);
      System.arraycopy(strings, 0, raw, 8 + formatted.length, strings.length);
      return raw;
    }

    @Override
    public byte[] volumeDiskExtents(String volumePath) {
      byte[] b = new byte[32];
      b[0] = 1;
      return b;
    }

    @Override
    public byte[] storageDeviceDescriptor(int diskNumber) {
      byte[] secret = (DISK_SECRET + "\u0001").getBytes(StandardCharsets.ISO_8859_1);
      byte[] b = new byte[36 + secret.length + 1];
      b[24] = 36;
      System.arraycopy(secret, 0, b, 36, secret.length);
      return b;
    }

    @Override
    public List<Adapter> adapters() {
      return Collections.singletonList(new Adapter("{" + DISK_SECRET + "}", 24,
          new byte[] {1, 2, 3, 4, 5, 6}));
    }

    @Override
    public byte[] machineGuid() throws NativeFailure {
      return (GUID_SECRET.substring(0, 8) + "\0" + GUID_SECRET.substring(8))
          .getBytes(StandardCharsets.UTF_16LE);
    }
  }

  @Test
  void windowsRefusalsNameReasonsButNoRawValue() {
    Detector detector = Detector.create(NS, Platform.WINDOWS,
        new WindowsReader(JnaSupport.Loaded.of(new HostileWindows()), "C:"))
        .allowOsInstallIds(true);

    assertThatThrownBy(detector::detect).isInstanceOfSatisfying(NoUsableSourceException.class,
        e -> {
          assertThat(e.failures()).extracting(f -> f.reason().label()).containsExactly(
              "placeholder", "missing", "missing", "missing", "missing");
          assertNoRaw(e);
        });
  }

  @Test
  void windowsNativeFailuresCarryOnlyTheCode() {
    WindowsApi failing = new HostileWindows() {
      @Override
      public byte[] rawSmbiosData() throws NativeFailure {
        throw NativeFailure.windows(31);
      }

      @Override
      public byte[] machineGuid() throws NativeFailure {
        throw NativeFailure.windows(1117);
      }
    };
    Detector detector = Detector.create(NS, Platform.WINDOWS,
        new WindowsReader(JnaSupport.Loaded.of(failing), "C:")).sources(Source.SMBIOS_SYSTEM_UUID,
            Source.OS_MACHINE_ID).allowOsInstallIds(true);

    assertThatThrownBy(detector::detect).isInstanceOfSatisfying(NoUsableSourceException.class,
        e -> {
          assertThat(e.getMessage()).contains("os error 31").contains("os error 1117");
          assertNoRaw(e);
        });
  }

  @Test
  void macRefusalsNameReasonsButNoRawValue() {
    MacApi hostile = new MacApi() {
      @Override
      public String platformUuid() {
        return PLATFORM_SECRET;
      }

      @Override
      public String platformSerial() {
        return SERIAL_SECRET + "é";
      }
    };
    Detector detector = Detector.create(NS, Platform.MACOS,
        new MacReader(JnaSupport.Loaded.of(hostile)));

    assertThatThrownBy(detector::detect).isInstanceOfSatisfying(NoUsableSourceException.class,
        e -> {
          assertThat(e.failures()).extracting(f -> f.reason().label())
              .containsExactly("missing", "missing");
          assertNoRaw(e);
        });
  }

  /** A context whose lookup throws with a message that carries a raw value. */
  public static class ThrowingContext {
    public Object getContentResolver() {
      throw new IllegalStateException(GUID_SECRET);
    }
  }

  @Test
  void androidFailureDoesNotCarryTheThrownMessage() {
    AndroidReader reader = new AndroidReader(new ThrowingContext(),
        ThrowingContext.class.getName(), Object.class.getName(), Object.class.getName());
    Detector detector = Detector.create(NS, Platform.ANDROID, reader).allowOsInstallIds(true);

    assertThatThrownBy(detector::detect).isInstanceOfSatisfying(NoUsableSourceException.class,
        e -> {
          assertThat(e.failures()).hasSize(1);
          assertNoRaw(e);
        });
  }

  @Test
  void successfulWindowsResultDoesNotCarryTheRawValueEither() {
    WindowsApi good = new HostileWindows() {
      @Override
      public byte[] machineGuid() throws NativeFailure {
        return (GUID_SECRET.toLowerCase(java.util.Locale.ROOT) + "\0")
            .getBytes(StandardCharsets.UTF_16LE);
      }
    };

    HardwareFingerprint result = Detector.create(NS, Platform.WINDOWS,
        new WindowsReader(JnaSupport.Loaded.of(good), "C:")).sources(Source.OS_MACHINE_ID)
        .allowOsInstallIds(true).detect();

    assertThat(result.toString()).doesNotContain("raw-guid").doesNotContain(result.value());
    assertThat(result.metadata().toString()).doesNotContain("raw-guid");
  }
}
