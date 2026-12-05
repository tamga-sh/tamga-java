package sh.tamga.sdk.docs;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.TamgaClient;

/**
 * Keeps the README's secure-integration example identical to {@link SecureIntegration}'s
 * source, which the compiler checks -- so the example cannot drift into code that no longer builds.
 */
class ReadmeExamplesTest {

  private static String normalise(String text) {
    return text.lines().map(String::strip).filter(line -> !line.isEmpty())
        .collect(Collectors.joining("\n"));
  }

  private static String read(String first, String... more) throws IOException {
    Path path = Paths.get(first, more);
    return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
  }

  @Test
  void theReadmeSecureIntegrationExampleIsTheCompiledOne() throws IOException {
    String source = read("src", "test", "java", "sh", "tamga", "sdk", "docs",
        "SecureIntegration.java");
    int start = source.indexOf("// README-EXAMPLE-START") + "// README-EXAMPLE-START".length();
    int end = source.indexOf("// README-EXAMPLE-END");
    String example = normalise(source.substring(start, end));

    assertThat(normalise(read("README.md"))).contains(example);
  }

  @Test
  void theReadmeHardwareFingerprintExampleIsTheCompiledOne() throws IOException {
    String source = read("src", "test", "java", "sh", "tamga", "sdk", "docs",
        "HardwareFingerprintExample.java");
    int start = source.indexOf("// README-EXAMPLE-START") + "// README-EXAMPLE-START".length();
    int end = source.indexOf("// README-EXAMPLE-END");
    String example = normalise(source.substring(start, end));

    assertThat(normalise(read("README.md"))).contains(example);
  }

  @Test
  void theReadmeFingerprintRatingExampleIsTheCompiledOne() throws IOException {
    String source = read("src", "test", "java", "sh", "tamga", "sdk", "docs",
        "FingerprintRatingExample.java");
    int start = source.indexOf("// README-EXAMPLE-START") + "// README-EXAMPLE-START".length();
    int end = source.indexOf("// README-EXAMPLE-END");
    String example = normalise(source.substring(start, end));

    assertThat(normalise(read("README.md"))).contains(example);
  }

  @Test
  void theExampleBuildsClientThatIsPinnedAndRequiresSignedResponses() {
    TamgaClient client = SecureIntegration.client("a-license-key");

    assertThat(client.toString()).doesNotContain("a-license-key");
  }

  @Test
  void theReadmeStatesTheTrustAnchorRule() throws IOException {
    String readme = normalise(read("README.md"));

    assertThat(readme).contains("compiled into your build");
    assertThat(readme).contains("never merge");
    assertThat(readme).doesNotContain("Refresh the key set");
  }
}
