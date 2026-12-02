package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.support.HwVectors;

/** The copied vectors are exactly the frozen ones: every file matches {@code MANIFEST.sha256}. */
class VectorManifestTest {

  private static String sha256(Path file) throws IOException, NoSuchAlgorithmException {
    byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file));
    StringBuilder hex = new StringBuilder();
    for (byte b : digest) {
      hex.append(String.format("%02x", b));
    }
    return hex.toString();
  }

  @Test
  void everyFileMatchesTheManifestAndNothingIsExtra() throws Exception {
    Path root = HwVectors.directory();
    List<String> lines = Files.readAllLines(root.resolve("MANIFEST.sha256"),
        StandardCharsets.UTF_8);
    List<String> listed = new ArrayList<>();

    for (String line : lines) {
      if (line.isBlank()) {
        continue;
      }
      String[] parts = line.split("  ", 2);
      listed.add(parts[1]);
      assertThat(sha256(root.resolve(parts[1]))).as(parts[1]).isEqualTo(parts[0]);
    }

    List<String> present;
    try (Stream<Path> walk = Files.walk(root)) {
      present = walk.filter(Files::isRegularFile)
          .map(p -> root.relativize(p).toString().replace('\\', '/'))
          .filter(p -> !p.equals("MANIFEST.sha256") && !p.equals("FROZEN")
              && !p.equals("PROVENANCE.md"))
          .collect(Collectors.toList());
    }
    assertThat(present).containsExactlyInAnyOrderElementsOf(listed);
  }

  @Test
  void frozenNamesTheSchemeAndTheManifestHash() throws Exception {
    Path root = HwVectors.directory();
    String frozen = new String(Files.readAllBytes(root.resolve("FROZEN")),
        StandardCharsets.UTF_8);

    assertThat(frozen).contains("scheme: tamga-hw-v1");
    assertThat(frozen).contains("manifest_sha256: " + sha256(root.resolve("MANIFEST.sha256")));
  }
}
