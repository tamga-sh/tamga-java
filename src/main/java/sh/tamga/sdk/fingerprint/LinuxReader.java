package sh.tamga.sdk.fingerprint;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads the Linux sources from files only: no process, no network, no dependency.
 *
 * <p>One injectable root {@code R} (the real one is {@code /}) covers {@code /sys}, {@code /run},
 * {@code /proc}, {@code /etc} and {@code /var}, so a test can point it at a fake tree. Text files
 * are read as bytes and judged byte by byte; a file that does not exist is {@code missing}, an
 * access refusal is {@code permission-denied}, and any other failure is {@code io-error}.
 */
final class LinuxReader implements PlatformReader {

  private static final int MAX_FILE_BYTES = 1 << 20;
  private static final int MAX_CHAIN_STEPS = 32;
  private static final Pattern MAJ_MIN = Pattern.compile("[0-9]+:[0-9]+");
  private static final Pattern NVME_DISK = Pattern.compile("nvme([0-9]+)n[0-9]+");
  private static final Comparator<String> BYTEWISE = Comparator.comparing(
      s -> s.getBytes(StandardCharsets.UTF_8), Arrays::compareUnsigned);

  private final Path root;

  LinuxReader(Path root) {
    this.root = root;
  }

  /** The result of reading one file: its bytes, an error, or "does not exist". */
  private static final class FileRead {
    private final byte[] bytes;
    private final Outcome error;

    FileRead(byte[] bytes, Outcome error) {
      this.bytes = bytes;
      this.error = error;
    }

    boolean exists() {
      return bytes != null || error != null;
    }

    boolean failed() {
      return error != null;
    }

    void wipe() {
      if (bytes != null) {
        Arrays.fill(bytes, (byte) 0);
      }
    }
  }

  @Override
  public ReadResult read(Source source) {
    switch (source) {
      case BOOT_DISK_SERIAL:
        return ReadResult.of(source, bootDiskSerial());
      case PERMANENT_MAC:
        return ReadResult.of(source, permanentMac());
      case SMBIOS_SYSTEM_UUID:
        return ReadResult.of(source, single(root.resolve("sys/class/dmi/id/product_uuid"),
            Normalise::uuidText));
      case SMBIOS_SERIAL:
        return ReadResult.of(source, OrderedFallback.resolve(Arrays.asList(
            candidate(root.resolve("sys/class/dmi/id/product_serial"), Normalise::serial),
            candidate(root.resolve("sys/class/dmi/id/board_serial"), Normalise::serial))));
      case OS_MACHINE_ID:
        return ReadResult.of(source, OrderedFallback.resolve(Arrays.asList(
            candidate(root.resolve("etc/machine-id"), Normalise::machineId),
            candidate(root.resolve("var/lib/dbus/machine-id"), Normalise::machineId))));
      default:
        return ReadResult.ofFailure(source, Reason.NOT_ON_THIS_PLATFORM);
    }
  }

  /** A source with one file: a file that does not exist is {@code missing}. */
  private Outcome single(Path file, java.util.function.Function<byte[], String> normalise) {
    Outcome outcome = candidate(file, normalise);
    return outcome != null ? outcome : Outcome.ofReason(Reason.MISSING);
  }

  /** One candidate file: {@code null} when it does not exist, else its gated outcome. */
  private static Outcome candidate(Path file,
      java.util.function.Function<byte[], String> normalise) {
    FileRead read = readFile(file);
    try {
      if (!read.exists()) {
        return null;
      }
      return read.failed() ? read.error : Outcome.gated(normalise.apply(read.bytes));
    } finally {
      read.wipe();
    }
  }

  private Outcome bootDiskSerial() {
    FileRead mountinfo = readFile(root.resolve("proc/self/mountinfo"));
    String majMin;
    try {
      if (!mountinfo.exists()) {
        return Outcome.ofReason(Reason.MISSING);
      }
      if (mountinfo.failed()) {
        return mountinfo.error;
      }
      majMin = rootMajMin(new String(mountinfo.bytes, StandardCharsets.ISO_8859_1));
    } finally {
      mountinfo.wipe();
    }
    if (majMin == null || !MAJ_MIN.matcher(majMin).matches()) {
      return Outcome.ofReason(Reason.MISSING);
    }
    Path[] disk = new Path[1];
    Outcome chain = physicalDisk(majMin, disk);
    if (chain != null) {
      return chain;
    }
    return diskSerial(disk[0]);
  }

  /** Field 3 of the last mountinfo line whose field 5 is exactly {@code /}, or {@code null}. */
  private static String rootMajMin(String mountinfo) {
    String found = null;
    for (String line : mountinfo.split("\n", -1)) {
      String[] fields = line.split(" ", -1);
      if (fields.length >= 5 && fields[4].equals("/")) {
        found = fields[2];
      }
    }
    return found;
  }

  /**
   * Walks from the block device to the physical disk, by markers and never by name: a directory
   * with a {@code partition} file continues at its parent, a directory with a {@code dm} or
   * {@code md} subdirectory continues at its first slave (bytewise). Returns {@code null} and
   * fills {@code diskOut} when it reached a disk, otherwise the failing outcome.
   */
  private Outcome physicalDisk(String majMin, Path[] diskOut) {
    Path start = root.resolve("sys/dev/block").resolve(majMin);
    if (!Files.exists(start)) {
      return Outcome.ofReason(Reason.MISSING);
    }
    try {
      Path dir = start.toRealPath();
      for (int steps = 0; steps <= MAX_CHAIN_STEPS; steps++) {
        if (Files.exists(dir.resolve("partition"))) {
          dir = dir.getParent();
          if (dir == null) {
            return Outcome.ofReason(Reason.MISSING);
          }
        } else if (Files.isDirectory(dir.resolve("dm")) || Files.isDirectory(dir.resolve("md"))) {
          Path first = firstSlave(dir.resolve("slaves"));
          if (first == null) {
            return Outcome.ofReason(Reason.MISSING);
          }
          dir = first.toRealPath();
        } else {
          diskOut[0] = dir;
          return null;
        }
      }
      return Outcome.ioError(null);
    } catch (NoSuchFileException e) {
      return Outcome.ofReason(Reason.MISSING);
    } catch (AccessDeniedException e) {
      return Outcome.ofReason(Reason.PERMISSION_DENIED);
    } catch (IOException e) {
      return Outcome.ioError(null);
    }
  }

  private static Path firstSlave(Path slaves) throws IOException {
    if (!Files.isDirectory(slaves)) {
      return null;
    }
    List<String> names = new ArrayList<>();
    try (DirectoryStream<Path> entries = Files.newDirectoryStream(slaves)) {
      for (Path entry : entries) {
        names.add(nameOf(entry));
      }
    }
    if (names.isEmpty()) {
      return null;
    }
    Collections.sort(names, BYTEWISE);
    return slaves.resolve(names.get(0));
  }

  private Outcome diskSerial(Path disk) {
    FileRead dev = readFile(disk.resolve("dev"));
    String devNumber;
    try {
      if (!dev.exists()) {
        return Outcome.ofReason(Reason.MISSING);
      }
      if (dev.failed()) {
        return dev.error;
      }
      int[] range = Normalise.trim(dev.bytes);
      devNumber = new String(dev.bytes, range[0], range[1] - range[0],
          StandardCharsets.ISO_8859_1);
    } finally {
      dev.wipe();
    }
    if (!MAJ_MIN.matcher(devNumber).matches()) {
      return Outcome.ofReason(Reason.MISSING);
    }
    List<Outcome> candidates = new ArrayList<>();
    FileRead udev = readFile(root.resolve("run/udev/data").resolve("b" + devNumber));
    try {
      if (udev.failed()) {
        candidates.add(udev.error);
      } else if (udev.exists()) {
        candidates.addAll(Udev.candidates(udev.bytes));
      }
    } finally {
      udev.wipe();
    }
    Matcher nvme = NVME_DISK.matcher(nameOf(disk));
    if (nvme.matches()) {
      candidates.add(candidate(
          root.resolve("sys/class/nvme").resolve("nvme" + nvme.group(1)).resolve("serial"),
          Normalise::serial));
    }
    return OrderedFallback.resolve(candidates);
  }

  private Outcome permanentMac() {
    Path net = root.resolve("sys/class/net");
    if (!Files.isDirectory(net)) {
      return Outcome.ofReason(Reason.MISSING);
    }
    List<String> names = new ArrayList<>();
    try (DirectoryStream<Path> entries = Files.newDirectoryStream(net)) {
      for (Path entry : entries) {
        names.add(nameOf(entry));
      }
    } catch (AccessDeniedException e) {
      return Outcome.ofReason(Reason.PERMISSION_DENIED);
    } catch (IOException e) {
      return Outcome.ioError(null);
    }
    Collections.sort(names, BYTEWISE);
    for (String name : names) {
      String mac = eligibleMac(net.resolve(name), name);
      if (mac != null) {
        return Outcome.ofValue(mac);
      }
    }
    return Outcome.ofReason(Reason.MISSING);
  }

  /** The interface's MAC when it is eligible, else {@code null}; skipping is never an error. */
  private static String eligibleMac(Path iface, String name) {
    if (name.equals("lo")) {
      return null;
    }
    FileRead assign = readFile(iface.resolve("addr_assign_type"));
    try {
      if (!assign.exists() || assign.failed()) {
        return null;
      }
      int[] range = Normalise.trim(assign.bytes);
      if (range[1] - range[0] != 1 || assign.bytes[range[0]] != '0') {
        return null;
      }
    } finally {
      assign.wipe();
    }
    Path device = iface.resolve("device");
    Path subsystem = device.resolve("subsystem");
    if (!Files.isSymbolicLink(device) || !Files.isSymbolicLink(subsystem)) {
      return null;
    }
    try {
      Path target = Files.readSymbolicLink(subsystem).getFileName();
      if (target != null && target.toString().equals("usb")) {
        return null;
      }
    } catch (IOException e) {
      return null;
    }
    FileRead address = readFile(iface.resolve("address"));
    try {
      if (!address.exists() || address.failed()) {
        return null;
      }
      String mac = Normalise.macText(address.bytes);
      if (mac == null || mac.equals("00:00:00:00:00:00") || mac.equals("ff:ff:ff:ff:ff:ff")) {
        return null;
      }
      return mac;
    } finally {
      address.wipe();
    }
  }

  /** The last name of a path that always has one: a directory entry or a resolved device. */
  private static String nameOf(Path path) {
    return Objects.requireNonNull(path.getFileName(), "path has a name").toString();
  }

  private static FileRead readFile(Path path) {
    if (Files.isDirectory(path)) {
      return new FileRead(null, null);
    }
    try (InputStream in = Files.newInputStream(path)) {
      return new FileRead(in.readNBytes(MAX_FILE_BYTES), null);
    } catch (NoSuchFileException e) {
      return new FileRead(null, null);
    } catch (AccessDeniedException e) {
      return new FileRead(null, Outcome.ofReason(Reason.PERMISSION_DENIED));
    } catch (IOException e) {
      return new FileRead(null, Outcome.ioError(null));
    }
  }
}
