package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.support.HwVectors;

/**
 * {@code detector.json}: the detector over mocked readers, one per platform. A reader key that the
 * case does not list must never be read, and a refused namespace or pin must not read anything.
 */
class DetectorVectorTest {

  /** Answers from the case's {@code readers}, counting reads and failing on an unlisted key. */
  private static final class MockReader implements PlatformReader {
    private final Platform platform;
    private final JsonNode readers;
    private int reads;

    MockReader(Platform platform, JsonNode readers) {
      this.platform = platform;
      this.readers = readers;
    }

    private Outcome answer(String key) {
      reads++;
      JsonNode result = readers.get(key);
      assertThat(result).as("reader key %s must be listed to be read", key).isNotNull();
      return result.has("value") ? Outcome.ofValue(result.get("value").asText())
          : Outcome.ofReason(reasonOf(result.get("reason").asText()));
    }

    @Override
    public ReadResult read(Source source) {
      if (!platform.implementsSource(source)) {
        return ReadResult.ofFailure(source, Reason.NOT_ON_THIS_PLATFORM);
      }
      if (platform == Platform.WINDOWS && source == Source.SMBIOS_SERIAL) {
        List<Supplier<Outcome>> chain = Arrays.asList(
            () -> answer("smbios-system-serial"), () -> answer("smbios-board-serial"));
        return ReadResult.of(source, OrderedFallback.resolveLazily(chain));
      }
      return ReadResult.of(source, answer(source.label()));
    }
  }

  /** The first label of the pin that is not a source label. */
  private static String unknownOf(JsonNode c) {
    for (JsonNode label : c.get("sources")) {
      try {
        Source.fromLabel(label.asText());
      } catch (IllegalArgumentException unknown) {
        return label.asText();
      }
    }
    throw new IllegalStateException("no unknown label in " + c.get("name").asText());
  }

  static Reason reasonOf(String label) {
    for (Reason reason : Reason.values()) {
      if (reason.label().equals(label)) {
        return reason;
      }
    }
    throw new IllegalStateException("unknown reason " + label);
  }

  static Stream<Arguments> cases() {
    return HwVectors.cases("detector.json", "cases");
  }

  /**
   * Maps the vector's platform to ours. There is no iOS type because a JVM never runs on iOS; its
   * rules (only {@code os-machine-id}, only with the opt-in) are the Android rules, so those
   * vectors run against the Android platform.
   */
  private static Platform platform(String label) {
    return "ios".equals(label) ? Platform.ANDROID
        : Platform.valueOf(label.toUpperCase(java.util.Locale.ROOT));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("cases")
  void behavesAsTheVectorSays(String name, JsonNode c) {
    String platformLabel = c.get("platform").asText();
    List<Source> pin = null;
    boolean unknownLabel = false;
    if (!c.get("sources").isNull()) {
      pin = new ArrayList<>();
      for (JsonNode label : c.get("sources")) {
        try {
          pin.add(Source.fromLabel(label.asText()));
        } catch (IllegalArgumentException unknown) {
          unknownLabel = true;
        }
      }
    }
    if (unknownLabel) {
      // The pin type is an enum, so an unknown label is refused one step earlier, where the label
      // is turned into a Source; the vector's expectation is "invalid-options" before any read.
      assertThat(c.get("expect").get("error").asText()).isEqualTo("invalid-options");
      assertThatThrownBy(() -> Source.fromLabel(unknownOf(c)))
          .isInstanceOf(IllegalArgumentException.class);
      return;
    }
    MockReader reader = new MockReader(platform(platformLabel), c.get("readers"));
    JsonNode expect = c.get("expect");

    if ("invalid-namespace".equals(expect.path("error").asText())) {
      assertThatThrownBy(() -> Detector.create(c.get("namespace").asText(),
          platform(platformLabel), reader)).isInstanceOf(InvalidNamespaceException.class);
      assertThat(reader.reads).isZero();
      return;
    }
    Detector detector = Detector.create(c.get("namespace").asText(), platform(platformLabel),
        reader).allowOsInstallIds(c.get("allow_os_install_ids").asBoolean());
    if (pin != null) {
      detector = detector.sources(pin);
    }
    Detector configured = detector;

    if ("invalid-options".equals(expect.path("error").asText())) {
      assertThatThrownBy(configured::detect).isInstanceOf(IllegalArgumentException.class)
          .isNotInstanceOf(InvalidNamespaceException.class);
      assertThat(reader.reads).isZero();
    } else if ("no-usable-source".equals(expect.path("error").asText())) {
      assertThatThrownBy(configured::detect).isInstanceOfSatisfying(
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
            if (expect.has("reason")) {
              assertThat(e.reason().map(Reason::label)).contains(expect.get("reason").asText());
            } else {
              assertThat(e.reason()).isEmpty();
            }
          });
    } else {
      HardwareFingerprint result = configured.detect();
      assertThat(result.value()).isEqualTo(expect.get("fingerprint").asText());
      assertThat(result.source().label()).isEqualTo(expect.get("source").asText());
      assertThat(result.strength().label()).isEqualTo(expect.get("strength").asText());
    }
  }
}
