package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Objects;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** What the vectors cannot materialise portably: refused reads and the reader's own edges. */
class LinuxReaderTest {

  @TempDir
  Path root;

  private Path file(String relative, String content) throws IOException {
    Path path = root.resolve(relative);
    Files.createDirectories(Objects.requireNonNull(path.getParent()));
    Files.write(path, content.getBytes(StandardCharsets.UTF_8));
    return path;
  }

  private static boolean canTestPermissions(Path file) throws IOException {
    boolean posix = file.getFileSystem().supportedFileAttributeViews().contains("posix");
    if (!posix) {
      return false;
    }
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("---------"));
    return !Files.isReadable(file);
  }

  @Test
  void refusedReadIsPermissionDeniedNotMissing() throws IOException {
    Path uuid = file("sys/class/dmi/id/product_uuid", "4c4c4544-0042-3510-8039-b7c04f594d32\n");
    assumeTrue(canTestPermissions(uuid), "needs POSIX permissions and a non-root user");

    ReadResult result = new LinuxReader(root).read(Source.SMBIOS_SYSTEM_UUID);

    assertThat(result.value()).isNull();
    assertThat(result.failure().reason()).isEqualTo(Reason.PERMISSION_DENIED);
  }

  @Test
  void refusedCandidateInTheFallbackStillLetsLaterOneWin() throws IOException {
    Path first = file("sys/class/dmi/id/product_serial", "SECRET-1\n");
    file("sys/class/dmi/id/board_serial", "BOARD-2\n");
    assumeTrue(canTestPermissions(first), "needs POSIX permissions and a non-root user");

    assertThat(new LinuxReader(root).read(Source.SMBIOS_SERIAL).value()).isEqualTo("BOARD-2");
  }

  @Test
  void directoryWhereFileShouldBeIsTreatedAsAbsent() throws IOException {
    Files.createDirectories(root.resolve("etc/machine-id"));

    assertThat(new LinuxReader(root).read(Source.OS_MACHINE_ID).failure().reason())
        .isEqualTo(Reason.MISSING);
  }

  @Test
  void hugeMountinfoIsReadWholeSoTheRootLineAfterThousandsOfMountsIsStillFound()
      throws IOException {
    assumeTrue(Platform.current() != Platform.WINDOWS, "needs symlinks and ':' in file names");
    StringBuilder mountinfo = new StringBuilder();
    for (int i = 0; i < 4000; i++) {
      mountinfo.append(i + 100).append(" 28 0:").append(i + 100)
          .append(" / /mnt/overlay-with-a-long-path-").append(i)
          .append(" rw,relatime shared:1 - tmpfs tmpfs rw\n");
    }
    mountinfo.append("28 1 8:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n");
    assertThat(mountinfo.length()).isGreaterThan(100 * 1024);
    file("proc/self/mountinfo", mountinfo.toString());
    file("sys/devices/pci/block/sda/dev", "8:0\n");
    file("run/udev/data/b8:0", "E:ID_SERIAL_SHORT=BIG-MOUNTINFO-SERIAL\n");
    Files.createDirectories(root.resolve("sys/dev/block"));
    Files.createSymbolicLink(root.resolve("sys/dev/block/8:1"),
        java.nio.file.Paths.get("../../devices/pci/block/sda"));

    ReadResult result = new LinuxReader(root).read(Source.BOOT_DISK_SERIAL);

    assertThat(result.value()).isEqualTo("BIG-MOUNTINFO-SERIAL");
  }

  @Test
  void refusedMountinfoAndNetworkDirectoryArePermissionDenied() throws IOException {
    Path mountinfo = file("proc/self/mountinfo", "28 1 8:1 / / rw - ext4 /dev/root rw\n");
    Path net = root.resolve("sys/class/net");
    Files.createDirectories(net);
    assumeTrue(canTestPermissions(mountinfo), "needs POSIX permissions and a non-root user");
    Files.setPosixFilePermissions(net, PosixFilePermissions.fromString("---------"));
    try {
      LinuxReader reader = new LinuxReader(root);

      assertThat(reader.read(Source.BOOT_DISK_SERIAL).failure().reason())
          .isEqualTo(Reason.PERMISSION_DENIED);
      assertThat(reader.read(Source.PERMANENT_MAC).failure().reason())
          .isEqualTo(Reason.PERMISSION_DENIED);
    } finally {
      Files.setPosixFilePermissions(net, PosixFilePermissions.fromString("rwx------"));
    }
  }

  private void bootTree(String mountinfoMajMin) throws IOException {
    file("proc/self/mountinfo", "28 1 " + mountinfoMajMin + " / / rw - ext4 /dev/root rw\n");
    file("sys/devices/pci/block/sda/dev", "8:0\n");
    file("run/udev/data/b8:0", "E:ID_SERIAL_SHORT=SERIAL-INSIDE-ROOT\n");
    Files.createDirectories(root.resolve("sys/dev/block"));
    Files.deleteIfExists(root.resolve("sys/dev/block/8:0"));
    Files.createSymbolicLink(root.resolve("sys/dev/block/8:0"),
        java.nio.file.Paths.get("../../devices/pci/block/sda"));
  }

  @Test
  void majMinThatIsNotDigitsColonDigitsIsMissingAndNeverBuildsPath() throws IOException {
    assumeTrue(Platform.current() != Platform.WINDOWS, "needs symlinks and ':' in file names");
    String[] bad = {"../../../x", "8:0/../8:0", "8", "8:", ":0", "a:b", "8:0\t", "8:-1", "８:0",
        "8:0\u0001", "..:..", "8:0:0"};

    for (String majMin : bad) {
      bootTree(majMin);
      Path outside = root.resolve("x");
      assertThat(new LinuxReader(root).read(Source.BOOT_DISK_SERIAL).failure().reason())
          .as(majMin).isEqualTo(Reason.MISSING);
      assertThat(outside).doesNotExist();
    }
  }

  @Test
  void devFileThatIsNotMajMinIsMissingNotPathIntoTheTree() throws IOException {
    assumeTrue(Platform.current() != Platform.WINDOWS, "needs symlinks and ':' in file names");
    bootTree("8:0");
    for (String dev : new String[] {"../../../run/udev/data/b8:0\n", "8:0/..\n", "\n", "x:y"}) {
      file("sys/devices/pci/block/sda/dev", dev);

      assertThat(new LinuxReader(root).read(Source.BOOT_DISK_SERIAL).failure().reason())
          .as(dev).isEqualTo(Reason.MISSING);
    }
  }

  @Test
  void mountinfoSplitsOnAsciiSpaceOnlySoNonBreakingSpaceInPathIsHarmless()
      throws IOException {
    assumeTrue(Platform.current() != Platform.WINDOWS, "needs symlinks and ':' in file names");
    bootTree("8:0");
    file("proc/self/mountinfo", "36 35 8:1 /a\u00a0b / rw - ext4 /dev/sda1 rw\n"
        + "40 35 9:9 /x\u2003y /mnt rw - ext4 /dev/sdb1 rw\n");
    Files.createSymbolicLink(root.resolve("sys/dev/block/8:1"),
        java.nio.file.Paths.get("../../devices/pci/block/sda"));

    assertThat(new LinuxReader(root).read(Source.BOOT_DISK_SERIAL).value())
        .isEqualTo("SERIAL-INSIDE-ROOT");
  }

  @Test
  void unreadableUdevFileFallsThroughToTheNvmeSerial() throws IOException {
    assumeTrue(Platform.current() != Platform.WINDOWS, "needs symlinks and ':' in file names");
    file("proc/self/mountinfo", "28 1 259:1 / / rw - ext4 /dev/root rw\n");
    file("sys/devices/pci/nvme/nvme0/nvme0n1/dev", "259:0\n");
    file("sys/class/nvme/nvme0/serial", "NVME-SERIAL-9\n");
    Files.createDirectories(root.resolve("sys/dev/block"));
    Files.createSymbolicLink(root.resolve("sys/dev/block/259:1"),
        java.nio.file.Paths.get("../../devices/pci/nvme/nvme0/nvme0n1"));
    Path udev = file("run/udev/data/b259:0", "E:ID_SERIAL_SHORT=FROM-UDEV\n");
    assumeTrue(canTestPermissions(udev), "needs POSIX permissions and a non-root user");

    assertThat(new LinuxReader(root).read(Source.BOOT_DISK_SERIAL).value())
        .isEqualTo("NVME-SERIAL-9");
  }

  private void nic(String name, String assignType, String address, String subsystemTarget)
      throws IOException {
    Path device = root.resolve("sys/devices/" + name);
    Files.createDirectories(device);
    Path iface = root.resolve("sys/class/net/" + name);
    Files.createDirectories(iface);
    if (assignType != null) {
      file("sys/class/net/" + name + "/addr_assign_type", assignType);
    }
    if (address != null) {
      file("sys/class/net/" + name + "/address", address);
    }
    if (subsystemTarget != null) {
      Files.createSymbolicLink(device.resolve("subsystem"),
          java.nio.file.Paths.get(subsystemTarget));
      Files.createSymbolicLink(iface.resolve("device"),
          java.nio.file.Paths.get("../../../devices/" + name));
    }
  }

  @Test
  void interfacesThatFailAnyEligibilityTestAreSkippedAndTheNextOneIsUsed() throws IOException {
    assumeTrue(Platform.current() != Platform.WINDOWS, "needs symlinks");
    nic("a-assign-two-chars", "00\n", "02:00:00:00:00:01\n", "../../bus/pci");
    nic("b-assign-nonzero", "3\n", "02:00:00:00:00:02\n", "../../bus/pci");
    nic("c-no-assign", null, "02:00:00:00:00:03\n", "../../bus/pci");
    nic("d-no-device", "0\n", "02:00:00:00:00:04\n", null);
    nic("e-usb", "0\n", "02:00:00:00:00:05\n", "../../bus/usb");
    nic("f-no-address", "0\n", null, "../../bus/pci");
    nic("g-bad-address", "0\n", "not a mac\n", "../../bus/pci");
    nic("h-zero-address", "0\n", "00:00:00:00:00:00\n", "../../bus/pci");
    nic("i-broadcast", "0\n", "FF:FF:FF:FF:FF:FF\n", "../../bus/pci");
    nic("lo", "0\n", "02:00:00:00:00:09\n", "../../bus/pci");
    nic("z-good", "0\n", "02:00:00:00:00:AA\n", "../../bus/pci");

    assertThat(new LinuxReader(root).read(Source.PERMANENT_MAC).value())
        .isEqualTo("02:00:00:00:00:aa");
  }

  @Test
  void interfaceWhoseFilesAreUnreadableIsSkipped() throws IOException {
    assumeTrue(Platform.current() != Platform.WINDOWS, "needs symlinks");
    nic("a-eth", "0\n", "02:00:00:00:00:01\n", "../../bus/pci");
    nic("b-eth", "0\n", "02:00:00:00:00:02\n", "../../bus/pci");
    Path assign = root.resolve("sys/class/net/a-eth/addr_assign_type");
    assumeTrue(canTestPermissions(assign), "needs POSIX permissions and a non-root user");

    assertThat(new LinuxReader(root).read(Source.PERMANENT_MAC).value())
        .isEqualTo("02:00:00:00:00:02");

    Files.setPosixFilePermissions(assign, PosixFilePermissions.fromString("rw-------"));
    Path address = root.resolve("sys/class/net/a-eth/address");
    Files.setPosixFilePermissions(address, PosixFilePermissions.fromString("---------"));

    assertThat(new LinuxReader(root).read(Source.PERMANENT_MAC).value())
        .isEqualTo("02:00:00:00:00:02");
  }

  @Test
  void fileBelowRegularFileIsAnIoErrorNotMissing() throws IOException {
    assumeTrue(Platform.current() != Platform.WINDOWS,
        "ENOTDIR is a POSIX error; the Linux reader is not used on Windows");
    file("etc", "this is a file where a directory should be");

    ReadResult result = new LinuxReader(root).read(Source.OS_MACHINE_ID);

    assertThat(result.failure().reason()).isEqualTo(Reason.IO_ERROR);
  }

  private void blockDevice(String relativeDevice, String devNumber, String link)
      throws IOException {
    file(relativeDevice + "/dev", devNumber + "\n");
    Files.createDirectories(root.resolve("sys/dev/block"));
    Files.createSymbolicLink(root.resolve("sys/dev/block/" + link),
        java.nio.file.Paths.get("../../" + relativeDevice.substring("sys/".length())));
  }

  @Test
  void deviceMapperWithoutSlavesOrWithAnUnresolvableSlaveIsNotSerial() throws IOException {
    assumeTrue(Platform.current() != Platform.WINDOWS, "needs symlinks and ':' in file names");
    file("proc/self/mountinfo", "28 1 253:0 / / rw - ext4 /dev/mapper/root rw\n");
    blockDevice("sys/devices/virtual/block/dm-0", "253:0", "253:0");
    Files.createDirectories(root.resolve("sys/devices/virtual/block/dm-0/dm"));

    assertThat(new LinuxReader(root).read(Source.BOOT_DISK_SERIAL).failure().reason())
        .as("no slaves directory").isEqualTo(Reason.MISSING);

    Files.createDirectories(root.resolve("sys/devices/virtual/block/dm-0/slaves"));
    Files.createSymbolicLink(root.resolve("sys/devices/virtual/block/dm-0/slaves/sda"),
        java.nio.file.Paths.get("../../../../pci/block/gone"));
    assertThat(new LinuxReader(root).read(Source.BOOT_DISK_SERIAL).failure().reason())
        .as("dangling slave").isEqualTo(Reason.MISSING);
  }

  @Test
  void slaveLinkThatLoopsIsAnIoError() throws IOException {
    assumeTrue(Platform.current() != Platform.WINDOWS, "needs symlinks and ':' in file names");
    file("proc/self/mountinfo", "28 1 253:0 / / rw - ext4 /dev/mapper/root rw\n");
    blockDevice("sys/devices/virtual/block/dm-0", "253:0", "253:0");
    Files.createDirectories(root.resolve("sys/devices/virtual/block/dm-0/dm"));
    Files.createDirectories(root.resolve("sys/devices/virtual/block/dm-0/slaves"));
    Files.createSymbolicLink(root.resolve("sys/devices/virtual/block/dm-0/slaves/loop"),
        java.nio.file.Paths.get("loop"));

    assertThat(new LinuxReader(root).read(Source.BOOT_DISK_SERIAL).failure().reason())
        .isEqualTo(Reason.IO_ERROR);
  }

  @Test
  void unreadableDevFileIsPermissionDeniedAndMissingOneIsMissing() throws IOException {
    assumeTrue(Platform.current() != Platform.WINDOWS, "needs symlinks and ':' in file names");
    file("proc/self/mountinfo", "28 1 8:0 / / rw - ext4 /dev/sda rw\n");
    blockDevice("sys/devices/pci/block/sda", "8:0", "8:0");
    Path dev = root.resolve("sys/devices/pci/block/sda/dev");
    assumeTrue(canTestPermissions(dev), "needs POSIX permissions and a non-root user");

    assertThat(new LinuxReader(root).read(Source.BOOT_DISK_SERIAL).failure().reason())
        .isEqualTo(Reason.PERMISSION_DENIED);

    Files.setPosixFilePermissions(dev, PosixFilePermissions.fromString("rw-------"));
    Files.delete(dev);
    assertThat(new LinuxReader(root).read(Source.BOOT_DISK_SERIAL).failure().reason())
        .isEqualTo(Reason.MISSING);
  }

  @Test
  void sourceLinuxDoesNotHaveIsUnavailable() {
    assertThat(new LinuxReader(root).read(Source.PLATFORM_UUID).failure().reason())
        .isEqualTo(Reason.NOT_ON_THIS_PLATFORM);
  }

  @Test
  void emptyRootHasNothingForAnySource() {
    LinuxReader reader = new LinuxReader(root);

    for (Source source : new Source[] {Source.BOOT_DISK_SERIAL, Source.PERMANENT_MAC,
        Source.SMBIOS_SYSTEM_UUID, Source.SMBIOS_SERIAL, Source.OS_MACHINE_ID}) {
      assertThat(reader.read(source).failure().reason()).as(source.label())
          .isEqualTo(Reason.MISSING);
    }
  }

  @Test
  void theRealMachineNeverCrashesAndNeverFailsWithAnUnexpectedReason() {
    assumeTrue(Platform.current() == Platform.LINUX, "reads the real /sys and /proc");
    LinuxReader reader = new LinuxReader(
        java.nio.file.FileSystems.getDefault().getRootDirectories().iterator().next());

    for (Source source : new Source[] {Source.BOOT_DISK_SERIAL, Source.PERMANENT_MAC,
        Source.OS_MACHINE_ID}) {
      ReadResult result = reader.read(source);
      if (!result.isValue()) {
        assertThat(result.failure().reason()).as(source.label())
            .isIn(Reason.MISSING, Reason.PLACEHOLDER, Reason.PERMISSION_DENIED);
      }
    }
  }
}
