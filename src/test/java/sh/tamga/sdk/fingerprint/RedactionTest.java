package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Formatting a result or an error never shows a raw value read from the machine. */
class RedactionTest {

  private static final String NS = "0b9d2f3e-5c61-4a7e-9d84-2f1c7a6b3e90";
  private static final String SECRET_SERIAL = "RAW-DISK-SERIAL-31337";
  private static final String SECRET_ID = "deadbeefcafe0123456789abcdef0011";

  @TempDir
  Path root;

  private void write(String relative, String text) throws IOException {
    Path path = root.resolve(relative);
    Files.createDirectories(Objects.requireNonNull(path.getParent()));
    Files.write(path, text.getBytes(StandardCharsets.UTF_8));
  }

  @Test
  void successfulResultShowsOnlySourceAndStrength() throws Exception {
    write("sys/class/dmi/id/product_serial", SECRET_SERIAL + "\n");

    HardwareFingerprint result = Detector.create(NS, Platform.LINUX, new LinuxReader(root))
        .sources(Source.SMBIOS_SERIAL).detect();

    String everything = result + " " + new ObjectMapper().writeValueAsString(result.metadata());
    assertThat(everything).doesNotContain(SECRET_SERIAL).doesNotContain(result.value());
  }

  @Test
  void failureNamesTheReasonsButNoValue() throws IOException {
    write("sys/class/dmi/id/product_serial", "default string\n");
    write("etc/machine-id", SECRET_ID + "\u0001\n");

    Detector detector = Detector.create(NS, Platform.LINUX, new LinuxReader(root))
        .sources(Source.SMBIOS_SERIAL, Source.OS_MACHINE_ID).allowOsInstallIds(true);

    assertThatThrownBy(detector::detect).isInstanceOfSatisfying(NoUsableSourceException.class,
        e -> {
          assertThat(e.getMessage()).contains("smbios-serial: placeholder")
              .contains("os-machine-id: missing")
              .doesNotContain("default string").doesNotContain(SECRET_ID);
          assertThat(e.failures().toString()).doesNotContain(SECRET_ID);
        });
  }

  @Test
  void rejectedNamespaceIsNotEchoed() {
    assertThatThrownBy(() -> HardwareFingerprints.detector("Super-Secret-Account-Slug"))
        .isInstanceOf(InvalidNamespaceException.class)
        .satisfies(e -> assertThat(e.getMessage()).doesNotContain("Super-Secret"));
  }

  @Test
  void sourceFailureWithHintAndCodeFormatsWithoutAnyValue() {
    SourceFailure failure = new SourceFailure(Source.BOOT_DISK_SERIAL, Reason.IO_ERROR, 5, "h");

    assertThat(failure.toString()).isEqualTo("boot-disk-serial: io-error (os error 5) - h");
  }
}
