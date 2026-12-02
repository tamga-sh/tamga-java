package sh.tamga.sdk.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.params.provider.Arguments;

/**
 * The shared hardware-fingerprint vectors, copied byte for byte into
 * {@code src/test/resources/hardware-fingerprint-vectors}. Tests iterate the files; no case is ever
 * named inline, so a case added to the vectors is picked up here without a code change.
 *
 * <p>Every file is read as UTF-8 explicitly (the platform default on the Windows CI leg is not).
 */
public final class HwVectors {

  /** The folder under test resources; also readable as a directory by tests that hash it. */
  public static final String ROOT = "/hardware-fingerprint-vectors/";

  private static final ObjectMapper JSON = new ObjectMapper();

  private HwVectors() {
  }

  /** Reads and parses one vector file, for example {@code smbios.json}. */
  public static JsonNode load(String relativePath) {
    try (InputStream stream = HwVectors.class.getResourceAsStream(ROOT + relativePath)) {
      if (stream == null) {
        throw new IllegalStateException("Missing vector resource: " + relativePath);
      }
      return JSON.readTree(new String(stream.readAllBytes(), StandardCharsets.UTF_8));
    } catch (IOException e) {
      throw new IllegalStateException("Unreadable vector resource: " + relativePath, e);
    }
  }

  /** The vectors folder on disk, for tests that check it against its manifest. */
  public static Path directory() {
    return Paths.get("src", "test", "resources", "hardware-fingerprint-vectors");
  }

  /** The cases of one file as named JUnit arguments: {@code (name, case)}. */
  public static Stream<Arguments> cases(String file, String listKey) {
    List<Arguments> out = new ArrayList<>();
    for (JsonNode node : load(file).get(listKey)) {
      out.add(Arguments.of(node.get("name").asText(), node));
    }
    return out.stream();
  }

  /** The manifests under {@code linux-tree/}, one per file, as {@code (name, manifest)}. */
  public static Stream<Arguments> linuxTrees() {
    try (Stream<Path> files = Files.list(directory().resolve("linux-tree"))) {
      List<Path> sorted = files
          .filter(p -> Objects.requireNonNull(p.getFileName()).toString().endsWith(".json"))
          .sorted().collect(Collectors.toList());
      List<Arguments> out = new ArrayList<>();
      for (Path path : sorted) {
        JsonNode manifest = load("linux-tree/" + Objects.requireNonNull(path.getFileName()));
        out.add(Arguments.of(manifest.get("name").asText(), manifest));
      }
      return out.stream();
    } catch (IOException e) {
      throw new IllegalStateException("Unreadable linux-tree folder", e);
    }
  }

  /** Lowercase hex to bytes. */
  public static byte[] hex(String hex) {
    byte[] out = new byte[hex.length() / 2];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
    }
    return out;
  }

  /** The bytes of a case that carries them as {@code <textKey>} (UTF-8) or {@code <hexKey>}. */
  public static byte[] bytes(JsonNode node, String textKey, String hexKey) {
    if (node.has(hexKey)) {
      return hex(node.get(hexKey).asText());
    }
    return node.get(textKey).asText().getBytes(StandardCharsets.UTF_8);
  }
}
