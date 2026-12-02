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
