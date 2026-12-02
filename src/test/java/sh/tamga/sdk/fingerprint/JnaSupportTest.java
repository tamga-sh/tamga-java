package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * JAVA-10: the JNA boundary, run once with JNA on the classpath and once with it removed. The build
 * sets {@code tamga.test.jna} to say which of the two this run is, and the first test checks it
 * against the classpath actually in use, so a run that was meant to be JNA-free cannot quietly have
 * JNA on it.
 */
class JnaSupportTest {

  private static final String EXPECTED = System.getProperty("tamga.test.jna");

  private static boolean jnaOnClasspath() {
    try {
      Class.forName("com.sun.jna.Native", false, JnaSupportTest.class.getClassLoader());
      return true;
    } catch (ClassNotFoundException | LinkageError e) {
      return false;
    }
  }

  @Test
  void theClasspathMatchesWhatTheBuildSaidThisRunIs() {
    assumeTrue(EXPECTED != null, "run through Gradle to know which classpath is intended");

    assertThat(jnaOnClasspath()).isEqualTo("present".equals(EXPECTED));
  }

  @Test
  void withoutJnaTheLoaderReportsAbsenceAndNamesTheCoordinates() {
    assumeTrue(!jnaOnClasspath());

    assertThat(JnaSupport.windows().isAbsent()).isTrue();
    assertThat(JnaSupport.mac().isAbsent()).isTrue();
    assertThat(JnaSupport.windows().hint()).contains("net.java.dev.jna:jna:5.19.1")
        .contains("net.java.dev.jna:jna-platform:5.19.1");
  }

  @Test
  void missingProbeClassIsAbsenceNotFailure() {
    JnaSupport.Loaded<WindowsApi> loaded = JnaSupport.load(getClass().getClassLoader(),
        "com.example.DoesNotExist", JnaSupport.WINDOWS_IMPL, WindowsApi.class);

    assertThat(loaded.isAbsent()).isTrue();
    assertThat(loaded.api()).isNull();
  }

  @Test
  void missingImplementationWithJnaPresentIsFailureNotAbsence() {
    assumeTrue(jnaOnClasspath());

    JnaSupport.Loaded<WindowsApi> loaded = JnaSupport.load(getClass().getClassLoader(),
        "com.sun.jna.platform.win32.Kernel32", "com.example.DoesNotExist", WindowsApi.class);

    assertThat(loaded.api()).isNull();
    assertThat(loaded.isAbsent()).isFalse();
    assertThat(loaded.hint()).isEqualTo(JnaSupport.INIT_HINT);
  }

  @Test
  void onMacOsTheJnaReaderReadsThePlatformUuidAndSerial() throws NativeFailure {
    assumeTrue(jnaOnClasspath() && Platform.current() == Platform.MACOS);

    MacApi api = JnaSupport.mac().api();

    assertThat(api).isNotNull();
    assertThat(api.platformUuid()).isNotBlank();
  }

  @Test
  void noClassOutsideTheTwoJnaFilesLinksToJna() throws IOException, URISyntaxException {
    Path classes = Paths.get(Detector.class.getProtectionDomain().getCodeSource().getLocation()
        .toURI());
    assumeTrue(Files.isDirectory(classes), "main classes are not a directory in this run");
    Path packageDir = classes.resolve("sh/tamga/sdk");
    byte[] needle = "com/sun/jna".getBytes(StandardCharsets.US_ASCII);

    List<String> linking;
    try (Stream<Path> files = Files.walk(packageDir)) {
      linking = files.filter(path -> path.toString().endsWith(".class"))
          .filter(path -> {
            String name = Objects.requireNonNull(path.getFileName()).toString();
            return !name.startsWith("JnaWindowsApi") && !name.startsWith("JnaMacApi");
          })
          .filter(path -> containsBytes(path, needle))
          .map(path -> Objects.requireNonNull(path.getFileName()).toString())
          .collect(Collectors.toList());
    }

    // A class link is stored with slashes ("com/sun/jna/..."); JnaSupport names the probe classes
    // with dots, as strings, which is exactly how it stays free of a link.
    assertThat(linking).isEmpty();
  }

  private static boolean containsBytes(Path file, byte[] needle) {
    try {
      byte[] haystack = Files.readAllBytes(file);
      outer:
      for (int i = 0; i + needle.length <= haystack.length; i++) {
        for (int j = 0; j < needle.length; j++) {
          if (haystack[i + j] != needle[j]) {
            continue outer;
          }
        }
        return true;
      }
      return false;
    } catch (IOException e) {
      throw new IllegalStateException("unreadable class file", e);
    }
  }
}
