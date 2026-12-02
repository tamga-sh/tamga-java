package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Stream;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.support.HwVectors;

/**
 * {@code linux-tree/*.json}: fake sysfs, proc, run and etc trees, materialised into a temp
 * directory and read through {@link LinuxReader}. Skipped on Windows: the trees need symlinks and
 * file names containing a colon, and the Linux reader is never used there.
 */
class LinuxTreeVectorTest {

  @TempDir
  Path root;

  static Stream<Arguments> trees() {
    return HwVectors.linuxTrees();
  }

  static void materialise(JsonNode manifest, Path target) throws IOException {
    for (JsonNode dir : manifest.get("dirs")) {
      Files.createDirectories(target.resolve(dir.asText()));
    }
    Iterator<Map.Entry<String, JsonNode>> files = manifest.get("files").fields();
    while (files.hasNext()) {
      Map.Entry<String, JsonNode> file = files.next();
      write(target.resolve(file.getKey()), file.getValue().asText().getBytes(
          StandardCharsets.UTF_8));
    }
    if (manifest.has("files_hex")) {
      Iterator<Map.Entry<String, JsonNode>> hexFiles = manifest.get("files_hex").fields();
      while (hexFiles.hasNext()) {
        Map.Entry<String, JsonNode> file = hexFiles.next();
        write(target.resolve(file.getKey()), HwVectors.hex(file.getValue().asText()));
      }
    }
    Iterator<Map.Entry<String, JsonNode>> links = manifest.get("symlinks").fields();
    while (links.hasNext()) {
      Map.Entry<String, JsonNode> link = links.next();
      Path path = target.resolve(link.getKey());
      Files.createDirectories(Objects.requireNonNull(path.getParent()));
      Files.createSymbolicLink(path, Paths.get(link.getValue().asText()));
    }
  }

  private static void write(Path path, byte[] bytes) throws IOException {
    Files.createDirectories(Objects.requireNonNull(path.getParent()));
    Files.write(path, bytes);
  }

  private static boolean isSourceLabel(String label) {
    try {
      Source.fromLabel(label);
      return true;
    } catch (IllegalArgumentException unknown) {
      return false;
    }
  }

  private static boolean windows() {
    return System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT)
        .startsWith("windows");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("trees")
  void everySourceReadsAsTheManifestSays(String name, JsonNode manifest) throws IOException {
    assumeFalse(windows(), "skipped on Windows: symlinks and ':' in names, Linux reader unused");
    materialise(manifest, root);
    LinuxReader reader = new LinuxReader(root);

    Iterator<Map.Entry<String, JsonNode>> expects = manifest.get("expect").fields();
    while (expects.hasNext()) {
      Map.Entry<String, JsonNode> expect = expects.next();
      ReadResult actual = reader.read(Source.fromLabel(expect.getKey()));
      if (expect.getValue().has("value")) {
        assertThat(actual.value()).as(expect.getKey()).isEqualTo(
            expect.getValue().get("value").asText());
      } else {
        assertThat(actual.value()).as(expect.getKey()).isNull();
        assertThat(actual.failure().reason().label()).as(expect.getKey())
            .isEqualTo(expect.getValue().get("reason").asText());
      }
    }
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("trees")
  void detectionOverTheTreeIsAsTheManifestSays(String name, JsonNode manifest)
      throws IOException {
    assumeFalse(windows(), "skipped on Windows: symlinks and ':' in names, Linux reader unused");
    materialise(manifest, root);
    if (!manifest.has("detect")) {
      return;
    }
    for (JsonNode d : manifest.get("detect")) {
      List<Source> pin = null;
      boolean expressible = true;
      if (!d.get("sources").isNull()) {
        pin = new ArrayList<>();
        for (JsonNode label : d.get("sources")) {
          try {
            pin.add(Source.fromLabel(label.asText()));
          } catch (IllegalArgumentException unknown) {
            expressible = false;
          }
        }
      }
      if (!expressible) {
        // The pin type is an enum, so the unknown label is refused where it becomes a Source; the
        // vector's expectation for it is "invalid-options" before any read.
        assertThat(d.get("expect").get("error").asText()).isEqualTo("invalid-options");
        for (JsonNode label : d.get("sources")) {
          if (!isSourceLabel(label.asText())) {
            assertThatThrownBy(() -> Source.fromLabel(label.asText()))
                .isInstanceOf(IllegalArgumentException.class);
          }
        }
        continue;
      }
      JsonNode expect = d.get("expect");
      String ns = d.get("namespace").asText();
      if ("invalid-namespace".equals(expect.path("error").asText())) {
        assertThatThrownBy(() -> Detector.create(ns, Platform.LINUX, new LinuxReader(root)))
            .as(d.get("name").asText()).isInstanceOf(InvalidNamespaceException.class);
        continue;
      }
      Detector detector = Detector.create(ns, Platform.LINUX, new LinuxReader(root))
          .allowOsInstallIds(d.get("allow_os_install_ids").asBoolean());
      if (pin != null) {
        detector = detector.sources(pin);
      }
      Detector configured = detector;
      String label = d.get("name").asText();
      if ("invalid-options".equals(expect.path("error").asText())) {
        assertThatThrownBy(configured::detect).as(label)
            .isInstanceOf(IllegalArgumentException.class);
      } else if ("no-usable-source".equals(expect.path("error").asText())) {
        assertThatThrownBy(configured::detect).as(label).isInstanceOfSatisfying(
            NoUsableSourceException.class, e -> {
              List<String> actual = new ArrayList<>();
              for (SourceFailure f : e.failures()) {
                actual.add(f.source().label() + "=" + f.reason().label());
              }
              List<String> wanted = new ArrayList<>();
              for (JsonNode r : expect.get("reasons")) {
                wanted.add(r.get("source").asText() + "=" + r.get("reason").asText());
              }
              assertThat(actual).isEqualTo(wanted);
            });
      } else {
        HardwareFingerprint result = configured.detect();
        assertThat(result.value()).as(label).isEqualTo(expect.get("fingerprint").asText());
        assertThat(result.source().label()).as(label).isEqualTo(expect.get("source").asText());
        assertThat(result.strength().label()).as(label)
            .isEqualTo(expect.get("strength").asText());
      }
    }
  }
}
