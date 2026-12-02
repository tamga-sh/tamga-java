package sh.tamga.sdk.fingerprint;

import com.sun.jna.Function;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.platform.win32.Advapi32;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.WinBase;
import com.sun.jna.platform.win32.WinNT;
import com.sun.jna.platform.win32.WinReg;
import com.sun.jna.ptr.IntByReference;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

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
  private static final int ERROR_BAD_LENGTH = 24;
  private static final int INITIAL_REGISTRY_BYTES = 256;
  private static final int MAX_REGISTRY_BYTES = 64 * 1024;

  /** Firmware and adapter tables are tens of KiB; anything past this is treated as a fault. */
  private static final int MAX_BUFFER_BYTES = 4 * 1024 * 1024;

  private static final int INITIAL_IOCTL_BUFFER_BYTES = 4096;
  private static final int MAX_ADAPTER_CHAIN = 4096;
  private static final int MAX_NAME_BYTES = 512;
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
   * what 32-bit Windows needs and is identical to cdecl on 64-bit. Held in a nested class so they
   * are bound on first use, not when this class is loaded: the offset walker below is tested on
   * every operating system and must not need kernel32.
   */
  private static final class Win32Functions {
    static final Function GET_SYSTEM_FIRMWARE_TABLE =
        Function.getFunction("kernel32", "GetSystemFirmwareTable", Function.ALT_CONVENTION);

    static final Function GET_ADAPTERS_ADDRESSES =
        Function.getFunction("iphlpapi", "GetAdaptersAddresses", Function.ALT_CONVENTION);

    private Win32Functions() {
    }
  }

  /**
   * Starts JNA's native support and binds every function this class calls, so a failure to do so
   * (a noexec temporary directory, a missing library) surfaces here, where {@code JnaSupport.load}
   * can turn it into an {@code io-error} with a hint, and not at the first read.
   */
  JnaWindowsApi() {
    Objects.requireNonNull(Kernel32.INSTANCE, "kernel32");
    Objects.requireNonNull(Advapi32.INSTANCE, "advapi32");
    Objects.requireNonNull(Win32Functions.GET_SYSTEM_FIRMWARE_TABLE, "GetSystemFirmwareTable");
    Objects.requireNonNull(Win32Functions.GET_ADAPTERS_ADDRESSES, "GetAdaptersAddresses");
  }

  @Override
  public byte[] rawSmbiosData() throws NativeFailure {
    // SAFETY: GetSystemFirmwareTable writes at most `size` bytes into the buffer it is given and
    // returns the size it needed, which is checked against the buffer before use. The buffer is
    // native memory owned by this method and released in the finally block.
    int size = firmwareTable(null, 0);
    if (size <= 0) {
      throw failure(Native.getLastError());
    }
    for (int attempt = 0; attempt < MAX_RETRIES; attempt++) {
      if (size > MAX_BUFFER_BYTES) {
        throw NativeFailure.windows(ERROR_INSUFFICIENT_BUFFER);
      }
      Memory buffer = new Memory(size);
      try {
        int written = firmwareTable(buffer, size);
        if (written <= 0) {
          throw failure(Native.getLastError());
        }
        if (written <= size) {
          return buffer.getByteArray(0, written);
        }
        size = written;
      } finally {
        wipe(buffer);
      }
    }
    throw NativeFailure.windows(ERROR_INSUFFICIENT_BUFFER);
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
          int error = Native.getLastError();
          int next = WindowsRetry.nextIoctlSize(error, size, MAX_BUFFER_BYTES);
          if (next < 0) {
            throw failure(error);
          }
          size = next;
        } finally {
          wipe(out);
        }
      }
      throw NativeFailure.windows(ERROR_MORE_DATA);
    } finally {
      Kernel32.INSTANCE.CloseHandle(handle);
    }
  }

  @Override
  public byte[] storageDeviceDescriptor(int diskNumber) throws NativeFailure {
    // SAFETY: as in volumeDiskExtents. The 12-byte STORAGE_PROPERTY_QUERY is three zero DWORDs:
    // PropertyId StorageDeviceProperty (0), QueryType PropertyStandardQuery (0), and the one-byte
    // AdditionalParameters padded to a DWORD.
    WinNT.HANDLE handle = open("\\\\.\\PhysicalDrive" + Integer.toUnsignedString(diskNumber));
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
            int error = Native.getLastError();
            int next = WindowsRetry.nextIoctlSize(error, size, MAX_BUFFER_BYTES);
            if (next < 0) {
              throw failure(error);
            }
            size = next;
          } finally {
            wipe(out);
          }
        }
        throw NativeFailure.windows(ERROR_MORE_DATA);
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
    // needs through `size`. The chain it writes lives inside that buffer, but the pointers in it
    // are data, not guarantees: walkAdapters checks every record and every name against the
    // buffer's bounds before it dereferences them, and caps the walk, so a bad Next or
    // AdapterName ends the walk instead of reading outside the allocation.
    IntByReference size = new IntByReference(16 * 1024);
    for (int attempt = 0; attempt < MAX_RETRIES; attempt++) {
      if (size.getValue() <= 0 || size.getValue() > MAX_BUFFER_BYTES) {
        throw NativeFailure.windows(ERROR_INSUFFICIENT_BUFFER);
      }
      Memory buffer = new Memory(size.getValue());
      try {
        int result = Win32Functions.GET_ADAPTERS_ADDRESSES.invokeInt(
            new Object[] {AF_UNSPEC, GAA_FLAGS_SKIP_ADDRESS_LISTS, null, buffer, size});
        switch (WindowsRetry.adapters(result)) {
          case GROW:
            continue;
          case EMPTY:
            return new ArrayList<>();
          case DONE:
            return walkAdapters(buffer, buffer.size(), Native.POINTER_SIZE);
          default:
            throw failure(result);
        }
      } finally {
        wipe(buffer);
      }
    }
    throw NativeFailure.windows(ERROR_BUFFER_OVERFLOW);
  }

  /**
   * Walks the {@code IP_ADAPTER_ADDRESSES_LH} chain by offset. The layout is the documented one:
   * an 8-byte head ({@code Length}, {@code IfIndex}), then {@code Next} and {@code AdapterName},
   * four address-list pointers, three string pointers, the 8-byte {@code PhysicalAddress}, and the
   * DWORDs {@code PhysicalAddressLength}, {@code Flags}, {@code Mtu} and {@code IfType}. Only the
   * pointers depend on the pointer size, so the offsets are derived from it rather than counted for
   * one architecture. Offsets are fixed distances inside one adapter record that
   * {@code GetAdaptersAddresses} wrote into the buffer.
   *
   * <p>Nothing in the chain is trusted: a record must lie wholly inside {@code [first, first+size)}
   * and its own {@code Length} must say it fits, and a name must start inside the buffer and end
   * with a NUL inside it. A record whose {@code Length} or position is invalid ends the walk,
   * keeping the adapters read so far; a record with a bad name is skipped and the walk goes on.
   *
   * @param first the start of the buffer {@code GetAdaptersAddresses} filled
   * @param size the size of that buffer in bytes
   * @param pointerSize 4 or 8
   */
  static List<Adapter> walkAdapters(Pointer first, long size, int pointerSize) {
    final int nextOffset = 8;
    final int nameOffset = 8 + pointerSize;
    final int physicalOffset = 8 + 9 * pointerSize;
    final int lengthOffset = physicalOffset + 8;
    final int typeOffset = physicalOffset + 20;
    final long base = Pointer.nativeValue(first);
    final long end = base + size;
    List<Adapter> adapters = new ArrayList<>();
    Pointer current = first;
    for (int i = 0; i < MAX_ADAPTER_CHAIN && current != null; i++) {
      long at = Pointer.nativeValue(current);
      if (at < base || at > end - (typeOffset + 4)) {
        break;
      }
      long recordLength = current.getInt(0) & 0xffffffffL;
      if (recordLength < typeOffset + 4 || recordLength > end - at) {
        break;
      }
      String name = boundedName(current.getPointer(nameOffset), base, end);
      if (name != null) {
        int length = Math.max(0, Math.min(current.getInt(lengthOffset), 8));
        byte[] address = current.getByteArray(physicalOffset, length);
        adapters.add(new Adapter(name, current.getInt(typeOffset), address));
        Arrays.fill(address, (byte) 0);
      }
      // A bad name makes only this adapter ineligible: the record itself is sound, so the chain
      // goes on, as the other SDKs do. A bad record Length or Next ends the walk above.
      current = current.getPointer(nextOffset);
    }
    return adapters;
  }

  /** A NUL-terminated ASCII name that lies wholly inside {@code [base, end)}, or {@code null}. */
  private static String boundedName(Pointer name, long base, long end) {
    if (name == null) {
      return null;
    }
    long at = Pointer.nativeValue(name);
    if (at < base || at >= end) {
      return null;
    }
    long limit = Math.min(end - at, MAX_NAME_BYTES);
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < limit; i++) {
      byte b = name.getByte(i);
      if (b == 0) {
        return out.toString();
      }
      if (b < 0) {
        return null;
      }
      out.append((char) b);
    }
    return null;
  }

  @Override
  public byte[] machineGuid() throws NativeFailure {
    // SAFETY: the key handle is closed in the finally block on every path. KEY_WOW64_64KEY selects
    // the 64-bit view, so a 32-bit JVM on 64-bit Windows reads the value a 64-bit process does. The
    // data is read raw rather than through a string helper that would stop at the first NUL.
    WinReg.HKEYByReference key = new WinReg.HKEYByReference();
    int opened = Advapi32.INSTANCE.RegOpenKeyEx(WinReg.HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Cryptography", 0, WinNT.KEY_READ | WinNT.KEY_WOW64_64KEY, key);
    if (opened != 0) {
      throw failure(opened);
    }
    try {
      int size = INITIAL_REGISTRY_BYTES;
      for (int attempt = 0; attempt < MAX_RETRIES; attempt++) {
        byte[] data = new byte[size];
        IntByReference type = new IntByReference();
        IntByReference length = new IntByReference(size);
        int result = Advapi32.INSTANCE.RegQueryValueEx(key.getValue(), "MachineGuid", 0, type,
            data, length);
        try {
          if (result == 0) {
            return type.getValue() == WinNT.REG_SZ
                ? Arrays.copyOf(data, Math.min(length.getValue(), size)) : null;
          }
          if (result != ERROR_MORE_DATA || length.getValue() > MAX_REGISTRY_BYTES) {
            throw failure(result);
          }
          size = Math.max(length.getValue(), size * 2);
        } finally {
          Arrays.fill(data, (byte) 0);
        }
      }
      throw NativeFailure.windows(ERROR_MORE_DATA);
    } finally {
      Advapi32.INSTANCE.RegCloseKey(key.getValue());
    }
  }

  private static WinNT.HANDLE open(String devicePath) throws NativeFailure {
    WinNT.HANDLE handle = Kernel32.INSTANCE.CreateFile(devicePath, 0, FILE_SHARE_READ_WRITE, null,
        WinNT.OPEN_EXISTING, 0, null);
    if (handle == null || WinBase.INVALID_HANDLE_VALUE.equals(handle)) {
      throw failure(Native.getLastError());
    }
    return handle;
  }

  private static int firmwareTable(Memory buffer, int size) {
    return Win32Functions.GET_SYSTEM_FIRMWARE_TABLE.invokeInt(new Object[] {RSMB, 0, buffer, size});
  }

  private static NativeFailure failure(int code) {
    return NativeFailure.windows(code == 0 ? ERROR_BAD_LENGTH : code);
  }

  private static void wipe(Memory memory) {
    memory.clear();
    memory.close();
  }
}
