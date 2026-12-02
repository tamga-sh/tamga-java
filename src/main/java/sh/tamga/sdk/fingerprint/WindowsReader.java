package sh.tamga.sdk.fingerprint;

import java.util.Arrays;
import java.util.List;
import java.util.function.Supplier;

/**
 * The Windows sources, interpreted in plain Java over the raw buffers a {@link WindowsApi}
 * returns. Without JNA there is no {@code WindowsApi}: every source that exists on Windows is then
 * {@code not-on-this-platform} with a hint naming the coordinates to add.
 */
final class WindowsReader implements PlatformReader {

  private final WindowsApi api;
  private final JnaSupport.Loaded<? extends WindowsApi> loaded;
  private final String systemDrive;
  private Smbios.Fields smbios;

  /**
   * Creates a reader.
   *
   * @param loaded the native calls, or why there are none (JNA absent, or unable to start)
   * @param systemDrive the system drive such as {@code C:}
   */
  WindowsReader(JnaSupport.Loaded<? extends WindowsApi> loaded, String systemDrive) {
    this.loaded = loaded;
    this.api = loaded.api();
    this.systemDrive = systemDrive;
  }

  @Override
  public String unavailableHint() {
    return loaded.isAbsent() ? loaded.hint() : null;
  }

  @Override
  public ReadResult read(Source source) {
    if (!Platform.WINDOWS.implementsSource(source)) {
      return ReadResult.ofFailure(source, Reason.NOT_ON_THIS_PLATFORM);
    }
    if (api == null) {
      return loaded.isAbsent()
          ? ReadResult.ofFailure(SourceFailure.notOnThisPlatform(source, loaded.hint()))
          : JnaSupport.initFailure(source);
    }
    try {
      return readNative(source);
    } catch (LinkageError | RuntimeException e) {
      // JNA's native part can fail at the first call (a noexec temp directory, a missing library),
      // then again as NoClassDefFoundError. The cause is dropped: a JNA error can embed a path.
      return JnaSupport.initFailure(source);
    }
  }

  private ReadResult readNative(Source source) {
    switch (source) {
      case SMBIOS_SYSTEM_UUID:
        return ReadResult.of(source, smbios().systemUuid());
      case SMBIOS_SERIAL:
        return ReadResult.of(source, OrderedFallback.resolveLazily(Arrays.<Supplier<Outcome>>asList(
            () -> smbios().systemSerial(), () -> smbios().boardSerial())));
      case BOOT_DISK_SERIAL:
        return ReadResult.of(source, bootDiskSerial());
      case PERMANENT_MAC:
        return ReadResult.of(source, permanentMac());
      default:
        return ReadResult.of(source, machineGuid());
    }
  }

  /** The firmware table is read and walked once per reader, however many sources use it. */
  private Smbios.Fields smbios() {
    if (smbios == null) {
      try {
        byte[] raw = api.rawSmbiosData();
        try {
          smbios = Smbios.parseRaw(raw);
        } finally {
          Arrays.fill(raw, (byte) 0);
        }
      } catch (NativeFailure e) {
        smbios = Smbios.Fields.all(e.toOutcome());
      }
    }
    return smbios;
  }

  private Outcome bootDiskSerial() {
    byte[] extents = null;
    byte[] descriptor = null;
    try {
      extents = api.volumeDiskExtents("\\\\.\\" + systemDrive);
      Outcome disk = WindowsBuffers.lowestDisk(extents);
      if (!disk.isValue()) {
        return disk;
      }
      descriptor = api.storageDeviceDescriptor(Integer.parseUnsignedInt(disk.value()));
      return WindowsBuffers.storageSerial(descriptor);
    } catch (NativeFailure e) {
      return e.toOutcome();
    } finally {
      wipe(extents);
      wipe(descriptor);
    }
  }

  private Outcome permanentMac() {
    try {
      List<WindowsApi.Adapter> adapters = api.adapters();
      try {
        return WindowsBuffers.adapterMac(adapters);
      } finally {
        for (WindowsApi.Adapter adapter : adapters) {
          adapter.wipe();
        }
      }
    } catch (NativeFailure e) {
      return e.toOutcome();
    }
  }

  private Outcome machineGuid() {
    try {
      byte[] registry = api.machineGuid();
      if (registry == null) {
        return Outcome.ofReason(Reason.MISSING);
      }
      byte[] ascii = null;
      try {
        ascii = registryText(registry);
        return ascii == null ? Outcome.ofReason(Reason.MISSING)
            : Outcome.gated(Normalise.machineId(ascii));
      } finally {
        wipe(registry);
        wipe(ascii);
      }
    } catch (NativeFailure e) {
      return e.toOutcome();
    }
  }

  /**
   * The ASCII bytes of a {@code REG_SZ} value's UTF-16LE data, or {@code null} when it is not text
   * this SDK accepts: an odd length, a character above ASCII (a lone surrogate included), or a NUL
   * anywhere but the single terminator. Nothing is truncated at a NUL and nothing is replaced.
   */
  static byte[] registryText(byte[] utf16le) {
    if (utf16le.length % 2 != 0) {
      return null;
    }
    int units = utf16le.length / 2;
    if (units > 0 && utf16le[utf16le.length - 2] == 0 && utf16le[utf16le.length - 1] == 0) {
      units--;
    }
    byte[] out = new byte[units];
    for (int i = 0; i < units; i++) {
      if (utf16le[2 * i + 1] != 0) {
        Arrays.fill(out, (byte) 0);
        return null;
      }
      out[i] = utf16le[2 * i];
    }
    return out;
  }

  private static void wipe(byte[] bytes) {
    if (bytes != null) {
      Arrays.fill(bytes, (byte) 0);
    }
  }
}
