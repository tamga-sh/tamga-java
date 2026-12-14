package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The state lock excludes another process, not just another thread (JJV-4). */
class FileStateBackendProcessTest {

  private static final Duration BOUND = Duration.ofSeconds(60);
  private static final String LOCKED = "LOCKED";

  /** Entry point of the forked JVM: takes the state lock, reports it, holds it until stdin ends. */
  public static final class Holder {
    private Holder() {
    }

    /** Takes the lock on the directory named by the first argument. */
    public static void main(String[] args) throws IOException {
      FileStateBackend backend = FileStateBackend.inDirectory(Paths.get(args[0]));
      backend.exclusive(() -> {
        System.out.println("a banner line before the marker");
        System.out.println(LOCKED);
        System.out.flush();
        try {
          while (System.in.read() >= 0) {
            // hold the lock until the parent closes the pipe
          }
        } catch (IOException e) {
          throw new IllegalStateException(e);
        }
        return null;
      });
    }
  }

  @TempDir
  Path dir;

  private Process fork() throws IOException {
    String java = Paths.get(System.getProperty("java.home"), "bin", "java").toString();
    return new ProcessBuilder(Arrays.asList(java, "-cp", System.getProperty("java.class.path"),
        Holder.class.getName(), dir.toString()))
        .redirectError(ProcessBuilder.Redirect.DISCARD).start();
  }

  /** Stdout lines before the marker (a JVM banner, say) are skipped; the end of stdout is not. */
  private static boolean readUntilLocked(BufferedReader out) throws IOException {
    String line = out.readLine();
    while (line != null) {
      if (LOCKED.equals(line)) {
        return true;
      }
      line = out.readLine();
    }
    return false;
  }

  @Test
  void anotherProcessHoldingTheLockExcludesUsUntilItReleases() throws Exception {
    Process child = fork();
    try (BufferedReader out = new BufferedReader(
        new InputStreamReader(child.getInputStream(), StandardCharsets.UTF_8))) {
      assertThat(assertTimeoutPreemptively(BOUND, () -> readUntilLocked(out))).isTrue();
      FileStateBackend ours = FileStateBackend.withLockSettings(dir, 400, 10,
          java.nio.channels.FileChannel::tryLock);

      assertThatThrownBy(() -> ours.exclusive(() -> "ran"))
          .isInstanceOf(IOException.class).hasMessageContaining("Timed out");

      OutputStream release = child.getOutputStream();
      release.close();
      assertThat(assertTimeoutPreemptively(BOUND, () -> child.waitFor())).isZero();
      FileStateBackend afterwards = FileStateBackend.withLockSettings(dir, 5_000, 10,
          java.nio.channels.FileChannel::tryLock);
      assertThat(afterwards.exclusive(() -> "ran")).isEqualTo("ran");
    } finally {
      child.destroyForcibly();
    }
  }
}
