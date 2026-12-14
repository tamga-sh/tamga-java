package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.support.OfflineVectors;

/** The vector copies are the server's, byte for byte: a drifted copy fails the build. */
class OfflineVectorProvenanceTest {

  private static final Pattern ROW =
      Pattern.compile("\\| `((?:server-minted/)?[a-z0-9_-]+\\.[a-z]+)` \\| `([0-9a-f]{64})` \\|");

  private static String sha256(byte[] data) throws NoSuchAlgorithmException {
    byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
    StringBuilder hex = new StringBuilder();
    for (byte value : digest) {
      hex.append(String.format("%02x", value));
    }
    return hex.toString();
  }

  @Test
  void everyVectorFileMatchesTheHashRecordedInProvenance() throws Exception {
    String provenance;
    try (InputStream stream =
        OfflineVectorProvenanceTest.class.getResourceAsStream("/offline-vectors/PROVENANCE.md")) {
      assertThat(stream).isNotNull();
      provenance = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }

    Matcher rows = ROW.matcher(provenance);
    int checked = 0;
    while (rows.find()) {
      assertThat(sha256(OfflineVectors.bytes(rows.group(1)))).as(rows.group(1))
          .isEqualTo(rows.group(2));
      checked++;
    }
    assertThat(checked).isEqualTo(9);
  }

  @Test
  void provenanceNamesTheSourceCommit() throws IOException {
    try (InputStream stream =
        OfflineVectorProvenanceTest.class.getResourceAsStream("/offline-vectors/PROVENANCE.md")) {
      String provenance = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
      assertThat(provenance).containsPattern("commit\\s+`[0-9a-f]{40}`");
    }
  }
}
