package sh.tamga.sdk.fingerprint;

import com.sun.jna.Function;
import com.sun.jna.LastErrorException;
import com.sun.jna.Memory;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;
import com.sun.jna.platform.win32.Advapi32Util;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.Win32Exception;
import com.sun.jna.platform.win32.WinBase;
import com.sun.jna.platform.win32.WinNT;
import com.sun.jna.platform.win32.WinReg;
import com.sun.jna.ptr.IntByReference;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The only file in this SDK that calls the Windows API. It exists solely behind
 * {@link JnaSupport}, which loads it reflectively after confirming JNA is on the classpath, so no
 * other class refers to it and a JVM without JNA never loads it.
 *
 * <p>Each native block below states why it is sound. Buffers come back as plain {@code byte[]} and
 * are interpreted by bounds-checked pure-Java parsers, never here. Native memory is wiped before it
 * is released, and the managed copies are wiped by the reader once it has parsed them.
 */
final class JnaWindowsApi implements WindowsApi {

  /** {@code 'RSMB'} as the multi-character constant Windows documents: first character highest. */
  private static final int RSMB = 0x52534D42;

  private static final int IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = 0x00560000;
  private static final int IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;
  private static final int FILE_SHARE_READ_WRITE = 0x3;
  private static final int ERROR_MORE_DATA = 234;
  private static final int ERROR_INSUFFICIENT_BUFFER = 122;
  private static final int ERROR_BUFFER_OVERFLOW = 111;
  private static final int ERROR_FILE_NOT_FOUND = 2;
  private static final int ERROR_BAD_LENGTH = 24;

  /** Firmware and adapter tables are tens of KiB; anything past this is treated as a fault. */
  private static final int MAX_BUFFER_BYTES = 4 * 1024 * 1024;

  private static final int INITIAL_IOCTL_BUFFER_BYTES = 4096;
  private static final int MAX_ADAPTER_CHAIN = 4096;
  private static final int MAX_RETRIES = 8;

  /**
   * GAA_FLAG_SKIP_ANYCAST, SKIP_MULTICAST and SKIP_DNS_SERVER (0x0E), as the contract fixes it. Not
   * SKIP_UNICAST and not INCLUDE_ALL_INTERFACES: either one changes which adapters are listed, and
   * with them which one sorts first.
   */
  private static final int GAA_FLAGS_SKIP_ADDRESS_LISTS = 0x2 | 0x4 | 0x8;

  private static final int AF_UNSPEC = 0;

  /**
   * {@code GetSystemFirmwareTable} and {@code GetAdaptersAddresses}, which {@code jna-platform}
   * does not map. They are bound by name through JNA's {@link Function} rather than a mapped
   * interface so the Java method names do not have to be the C ones; the stdcall convention is
   * what 32-bit Windows needs and is identical to cdecl on 64-bit.
   */
  private static final Function GET_SYSTEM_FIRMWARE_TABLE =
      Function.getFunction("kernel32", "GetSystemFirmwareTable", Function.ALT_CONVENTION);

  private static final Function GET_ADAPTERS_ADDRESSES =
      Function.getFunction("iphlpapi", "GetAdaptersAddresses", Function.ALT_CONVENTION);

  /**
   * The leading part of {@code IP_ADAPTER_ADDRESSES_LH}, up to {@code IfType}. JNA computes the
   * field offsets for the running architecture, which is what keeps the 32-bit and 64-bit layouts
   * from being hand-counted here.
   */
  @Structure.FieldOrder({"length", "ifIndex", "next", "adapterName", "firstUnicastAddress",
      "firstAnycastAddress", "firstMulticastAddress", "firstDnsServerAddress", "dnsSuffix",
      "description", "friendlyName", "physicalAddress", "physicalAddressLength", "flags", "mtu",
      "ifType"})
  public static final class AdapterAddresses extends Structure {
    // JNA maps these by position, not by name, and needs them public and mutable.
    public int length;
    public int ifIndex;
    public Pointer next;
    public Pointer adapterName;
    public Pointer firstUnicastAddress;
    public Pointer firstAnycastAddress;
    public Pointer firstMulticastAddress;
    public Pointer firstDnsServerAddress;
    public Pointer dnsSuffix;
    public Pointer description;
    public Pointer friendlyName;
    public byte[] physicalAddress = new byte[8];
    public int physicalAddressLength;
    public int flags;
    public int mtu;
    public int ifType;

    AdapterAddresses(Pointer pointer) {
      super(pointer);
      read();
    }
  }

  @Override
  public byte[] rawSmbiosData() throws NativeFailure {
    // SAFETY: GetSystemFirmwareTable writes at most `size` bytes into the buffer it is given and
    // returns the size it needed, which is checked against the buffer before use. The buffer is
    // native memory owned by this method and released in the finally block.
    int size = GET_SYSTEM_FIRMWARE_TABLE.invokeInt(new Object[] {RSMB, 0, null, 0});
    if (size <= 0) {
      throw failure(Kernel32.INSTANCE.GetLastError());
    }
    for (int attempt = 0; attempt < MAX_RETRIES; attempt++) {
      if (size > MAX_BUFFER_BYTES) {
        throw new NativeFailure(ERROR_INSUFFICIENT_BUFFER, false);
      }
      Memory buffer = new Memory(size);
      try {
        int written = GET_SYSTEM_FIRMWARE_TABLE.invokeInt(new Object[] {RSMB, 0, buffer, size});
        if (written <= 0) {
          throw failure(Kernel32.INSTANCE.GetLastError());
        }
        if (written <= size) {
          return buffer.getByteArray(0, written);
        }
        size = written;
      } finally {
        wipe(buffer);
      }
    }
    throw new NativeFailure(ERROR_INSUFFICIENT_BUFFER, false);
  }

  @Override
  public byte[] volumeDiskExtents(String volumePath) throws NativeFailure {
    // SAFETY: the handle is opened with access 0 (query only, no administrator rights), is closed
    // in the finally block on every path, and DeviceIoControl writes at most `size` bytes into a
    // native buffer this method owns.
    WinNT.HANDLE handle = open(volumePath);
    try {
      int size = INITIAL_IOCTL_BUFFER_BYTES;
      for (int attempt = 0; attempt < MAX_RETRIES; attempt++) {
        Memory out = new Memory(size);
        try {
          IntByReference returned = new IntByReference();
          boolean ok = Kernel32.INSTANCE.DeviceIoControl(handle,
              IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, null, 0, out, size, returned, null);
          if (ok) {
            return out.getByteArray(0, Math.min(returned.getValue(), size));
          }
          int error = Kernel32.INSTANCE.GetLastError();
          if (error != ERROR_MORE_DATA || size >= MAX_BUFFER_BYTES) {
            throw failure(error);
          }
          size = Math.min(size * 4, MAX_BUFFER_BYTES);
        } finally {
          wipe(out);
        }
      }
      throw new NativeFailure(ERROR_MORE_DATA, false);
    } finally {
      Kernel32.INSTANCE.CloseHandle(handle);
    }
  }

  @Override
  public byte[] storageDeviceDescriptor(int diskNumber) throws NativeFailure {
    // SAFETY: as in volumeDiskExtents. The 12-byte STORAGE_PROPERTY_QUERY is three zero DWORDs:
    // PropertyId StorageDeviceProperty (0), QueryType PropertyStandardQuery (0), and the one-byte
    // AdditionalParameters padded to a DWORD.
    WinNT.HANDLE handle = open("\\\\.\\PhysicalDrive" + diskNumber);
    try {
      Memory query = new Memory(12);
      query.clear();
      int size = INITIAL_IOCTL_BUFFER_BYTES;
      try {
        for (int attempt = 0; attempt < MAX_RETRIES; attempt++) {
          Memory out = new Memory(size);
          try {
            IntByReference returned = new IntByReference();
            boolean ok = Kernel32.INSTANCE.DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY,
                query, 12, out, size, returned, null);
            if (ok) {
              return out.getByteArray(0, Math.min(returned.getValue(), size));
            }
            int error = Kernel32.INSTANCE.GetLastError();
            boolean tooSmall = error == ERROR_MORE_DATA || error == ERROR_INSUFFICIENT_BUFFER;
            if (!tooSmall || size >= MAX_BUFFER_BYTES) {
              throw failure(error);
            }
            size = Math.min(size * 4, MAX_BUFFER_BYTES);
          } finally {
            wipe(out);
          }
        }
        throw new NativeFailure(ERROR_MORE_DATA, false);
      } finally {
        wipe(query);
      }
    } finally {
      Kernel32.INSTANCE.CloseHandle(handle);
    }
  }

  @Override
  public List<Adapter> adapters() throws NativeFailure {
    // SAFETY: GetAdaptersAddresses fills a native buffer this method owns and reports the size it
    // needs through `size`. The returned chain lives wholly inside that buffer, so the structures
    // read from it are valid until the finally block releases it, and the walk is capped so a
    // corrupt `Next` pointer cannot loop forever.
    IntByReference size = new IntByReference(16 * 1024);
    for (int attempt = 0; attempt < MAX_RETRIES; attempt++) {
      if (size.getValue() <= 0 || size.getValue() > MAX_BUFFER_BYTES) {
        throw new NativeFailure(ERROR_INSUFFICIENT_BUFFER, false);
      }
      Memory buffer = new Memory(size.getValue());
      try {
        int result = GET_ADAPTERS_ADDRESSES.invokeInt(
            new Object[] {AF_UNSPEC, GAA_FLAGS_SKIP_ADDRESS_LISTS, null, buffer, size});
        if (result == ERROR_BUFFER_OVERFLOW) {
          continue;
        }
        if (result != 0) {
          throw failure(result);
        }
        return walkAdapters(buffer);
      } finally {
        wipe(buffer);
      }
    }
    throw new NativeFailure(ERROR_BUFFER_OVERFLOW, false);
  }

  private static List<Adapter> walkAdapters(Pointer first) {
    List<Adapter> adapters = new ArrayList<>();
    Pointer current = first;
    for (int i = 0; i < MAX_ADAPTER_CHAIN && current != null; i++) {
      AdapterAddresses entry = new AdapterAddresses(current);
      int length = Math.max(0, Math.min(entry.physicalAddressLength, entry.physicalAddress.length));
      String name = entry.adapterName == null ? ""
          : entry.adapterName.getString(0, StandardCharsets.US_ASCII.name());
      adapters.add(new Adapter(name, entry.ifType, Arrays.copyOf(entry.physicalAddress, length)));
      current = entry.next;
    }
    return adapters;
  }

  @Override
  public String machineGuid() throws NativeFailure {
    // SAFETY: a registry read through JNA's checked wrapper. KEY_WOW64_64KEY selects the 64-bit
    // view, so a 32-bit JVM on 64-bit Windows reads the same value a 64-bit process does.
    try {
      return Advapi32Util.registryGetStringValue(WinReg.HKEY_LOCAL_MACHINE,
          "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", WinNT.KEY_WOW64_64KEY);
    } catch (Win32Exception e) {
      int code = e.getErrorCode();
      if (code == ERROR_FILE_NOT_FOUND) {
        return null;
      }
      throw failure(code);
    } catch (LastErrorException e) {
      throw failure(e.getErrorCode());
    }
  }

  private static WinNT.HANDLE open(String devicePath) throws NativeFailure {
    WinNT.HANDLE handle = Kernel32.INSTANCE.CreateFile(devicePath, 0, FILE_SHARE_READ_WRITE, null,
        WinNT.OPEN_EXISTING, 0, null);
    if (handle == null || WinBase.INVALID_HANDLE_VALUE.equals(handle)) {
      throw failure(Kernel32.INSTANCE.GetLastError());
    }
    return handle;
  }

  private static NativeFailure failure(int code) {
    return new NativeFailure(code == 0 ? ERROR_BAD_LENGTH : code,
        code == NativeFailure.WINDOWS_ACCESS_DENIED);
  }

  private static void wipe(Memory memory) {
    memory.clear();
    memory.close();
  }
}
