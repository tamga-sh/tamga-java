package sh.tamga.sdk.fingerprint;

import java.util.List;

/**
 * The Windows calls the reader needs, one method per call, returning raw buffers.
 *
 * <p>This seam exists so everything that interprets those buffers is plain Java that runs, and is
 * tested, on every operating system. Only the implementation behind it is Windows-only and needs
 * JNA.
 */
interface WindowsApi {

  /** One adapter from {@code GetAdaptersAddresses}, reduced to what the reader looks at. */
  final class Adapter {
    private final String adapterName;
    private final int ifType;
    private final byte[] physicalAddress;

    Adapter(String adapterName, int ifType, byte[] physicalAddress) {
      this.adapterName = adapterName;
      this.ifType = ifType;
      this.physicalAddress = physicalAddress.clone();
    }

    /** The adapter's GUID string, which is stable across reboots unlike {@code IfIndex}. */
    String adapterName() {
      return adapterName;
    }

    /** The {@code IfType} constant. */
    int ifType() {
      return ifType;
    }

    /** The physical address, already cut to its real length. */
    byte[] physicalAddress() {
      return physicalAddress.clone();
    }

    /** Zeroes the address this adapter holds; the reader calls it once it has used the list. */
    void wipe() {
      java.util.Arrays.fill(physicalAddress, (byte) 0);
    }
  }

  /**
   * Returns the whole {@code RawSMBIOSData} structure from
   * {@code GetSystemFirmwareTable('RSMB', 0, ...)}: its five-field header followed by the table.
   */
  byte[] rawSmbiosData() throws NativeFailure;

  /**
   * Returns the {@code VOLUME_DISK_EXTENTS} buffer for the volume, from
   * {@code IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS} on a handle opened with access 0.
   *
   * @param volumePath the device path, for example {@code \\.\C:}
   */
  byte[] volumeDiskExtents(String volumePath) throws NativeFailure;

  /**
   * Returns the {@code STORAGE_DEVICE_DESCRIPTOR} buffer for a physical drive, from
   * {@code IOCTL_STORAGE_QUERY_PROPERTY} ({@code StorageDeviceProperty},
   * {@code PropertyStandardQuery}) on a handle opened with access 0.
   */
  byte[] storageDeviceDescriptor(int diskNumber) throws NativeFailure;

  /** Returns the adapters from {@code GetAdaptersAddresses}. */
  List<Adapter> adapters() throws NativeFailure;

  /**
   * Returns the raw data of {@code HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid}, read
   * through the 64-bit registry view so a 32-bit JVM reads the same value: the bytes of a
   * {@code REG_SZ} value (UTF-16LE, normally with its terminator), untouched, so an embedded NUL or
   * invalid text can be seen rather than truncated away. {@code null} when it is absent or is not a
   * {@code REG_SZ}.
   */
  byte[] machineGuid() throws NativeFailure;
}
