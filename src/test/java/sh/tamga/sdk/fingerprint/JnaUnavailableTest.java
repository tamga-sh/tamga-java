package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * JNA missing, and JNA present but unable to start. The first is the contract's "no hardware source
 * is available": an EMPTY attempts list with the reason {@code not-on-this-platform}, and the hint
 * on the error. The second is a real failure of a source that exists, and must never escape
 * {@code detect()} as an {@link Error}.
 */
class JnaUnavailableTest {

  private static final String NS = "0b9d2f3e-5c61-4a7e-9d84-2f1c7a6b3e90";

  private static MacApi throwingMac(Throwable toThrow) {
    return new MacApi() {
      @Override
      public String platformUuid() {
        throw sneaky(toThrow);
      }

      @Override
      public String platformSerial() {
        throw sneaky(toThrow);
      }
    };
  }

  /** Throws an Error or a RuntimeException from a method that declares neither. */
  private static RuntimeException sneaky(Throwable t) {
    if (t instanceof Error) {
      throw (Error) t;
    }
    throw (RuntimeException) t;
  }

  @Test
  void windowsWithoutJnaIsAnEmptyListWithTheHintOnTheError() {
    Detector detector = Detector.create(NS, Platform.WINDOWS,
        new WindowsReader(JnaSupport.Loaded.absent(), "C:"));

    for (boolean allow : new boolean[] {false, true}) {
      assertThatThrownBy(detector.allowOsInstallIds(allow)::detect).isInstanceOfSatisfying(
          NoUsableSourceException.class, e -> {
            assertThat(e.failures()).isEmpty();
            assertThat(e.reason()).contains(Reason.NOT_ON_THIS_PLATFORM);
            assertThat(e.hint()).hasValueSatisfying(
                hint -> assertThat(hint).contains("net.java.dev.jna:jna:5.19.1")
                    .contains("net.java.dev.jna:jna-platform:5.19.1"));
            assertThat(e.getMessage()).contains("net.java.dev.jna:jna:5.19.1");
          });
    }
  }

  @Test
  void macWithoutJnaIsAnEmptyListWithTheHintOnTheError() {
    Detector detector = Detector.create(NS, Platform.MACOS,
        new MacReader(JnaSupport.Loaded.absent()));

    assertThatThrownBy(detector::detect).isInstanceOfSatisfying(NoUsableSourceException.class,
        e -> {
          assertThat(e.failures()).isEmpty();
          assertThat(e.reason()).contains(Reason.NOT_ON_THIS_PLATFORM);
          assertThat(e.hint()).isPresent();
        });
  }

  @Test
  void pinnedSourceWithoutJnaIsStillTriedAndCarriesTheHint() {
    Detector detector = Detector.create(NS, Platform.WINDOWS,
        new WindowsReader(JnaSupport.Loaded.absent(), "C:")).sources(Source.PERMANENT_MAC);

    assertThatThrownBy(detector::detect).isInstanceOfSatisfying(NoUsableSourceException.class,
        e -> {
          assertThat(e.failures()).hasSize(1);
          assertThat(e.failures().get(0).reason()).isEqualTo(Reason.NOT_ON_THIS_PLATFORM);
          assertThat(e.failures().get(0).hint()).isPresent();
          assertThat(e.reason()).isEmpty();
        });
  }

  @Test
  void errorWithNothingTriedOnAnOtherPlatformHasNoHint() {
    assertThatThrownBy(() -> Detector.create(NS, Platform.OTHER,
        source -> ReadResult.ofFailure(source, Reason.NOT_ON_THIS_PLATFORM)).detect())
        .isInstanceOfSatisfying(NoUsableSourceException.class, e -> {
          assertThat(e.failures()).isEmpty();
          assertThat(e.hint()).isEmpty();
        });
  }

  @Test
  void jnaThatCannotStartIsAnIoErrorWithHintForEverySourceNotAnAbsence() {
    Detector detector = Detector.create(NS, Platform.WINDOWS,
        new WindowsReader(JnaSupport.Loaded.failed(), "C:"));

    assertThatThrownBy(detector::detect).isInstanceOfSatisfying(NoUsableSourceException.class,
        e -> {
          assertThat(e.failures()).hasSize(4);
          assertThat(e.reason()).isEmpty();
          for (SourceFailure failure : e.failures()) {
            assertThat(failure.reason()).isEqualTo(Reason.IO_ERROR);
            assertThat(failure.hint()).hasValue(JnaSupport.INIT_HINT);
          }
        });
  }

  @Test
  void nativeCallThatThrowsAnErrorOrAnExceptionIsAnIoErrorEveryTimeNeverAnEscape() {
    Throwable[] boom = {new UnsatisfiedLinkError("Could not find JNA native support"),
        new NoClassDefFoundError("Could not initialize class com.sun.jna.Native"),
        new ExceptionInInitializerError("clinit"), new IllegalStateException("odd")};

    for (Throwable toThrow : boom) {
      Detector detector = Detector.create(NS, Platform.MACOS,
          new MacReader(JnaSupport.Loaded.of(throwingMac(toThrow))));

      for (int call = 0; call < 2; call++) {
        assertThatThrownBy(detector::detect).as(toThrow.toString())
            .isInstanceOfSatisfying(NoUsableSourceException.class, e -> {
              assertThat(e.failures()).hasSize(2);
              for (SourceFailure failure : e.failures()) {
                assertThat(failure.reason()).isEqualTo(Reason.IO_ERROR);
                assertThat(failure.hint()).hasValue(JnaSupport.INIT_HINT);
                assertThat(failure.toString()).doesNotContain("Could not find JNA")
                    .doesNotContain("clinit").doesNotContain("odd");
              }
            });
      }
    }
  }

  @Test
  void windowsApiThatThrowsAnErrorInEveryCallIsContainedToo() {
    WindowsApi throwing = new WindowsApi() {
      @Override
      public byte[] rawSmbiosData() {
        throw new UnsatisfiedLinkError("no kernel32");
      }

      @Override
      public byte[] volumeDiskExtents(String volumePath) {
        throw new NoClassDefFoundError("Kernel32");
      }

      @Override
      public byte[] storageDeviceDescriptor(int diskNumber) {
        throw new UnsatisfiedLinkError("x");
      }

      @Override
      public List<Adapter> adapters() {
        throw new UnsatisfiedLinkError("x");
      }

      @Override
      public byte[] machineGuid() {
        throw new IllegalStateException("x");
      }
    };
    WindowsReader reader = new WindowsReader(JnaSupport.Loaded.of(throwing), "C:");

    for (Source source : new Source[] {Source.SMBIOS_SYSTEM_UUID, Source.SMBIOS_SERIAL,
        Source.BOOT_DISK_SERIAL, Source.PERMANENT_MAC, Source.OS_MACHINE_ID}) {
      SourceFailure failure = reader.read(source).failure();
      assertThat(failure.reason()).as(source.label()).isEqualTo(Reason.IO_ERROR);
      assertThat(failure.hint()).as(source.label()).hasValue(JnaSupport.INIT_HINT);
    }
  }

  /** An implementation whose constructor fails the way a native init failure does. */
  public static final class ExplodingApi implements MacApi {
    public ExplodingApi() {
      throw new UnsatisfiedLinkError("Could not find JNA native support");
    }

    @Override
    public String platformUuid() {
      return null;
    }

    @Override
    public String platformSerial() {
      return null;
    }
  }

  @Test
  void loadingAnImplementationThatFailsToInitialiseIsFailureNotAnEscape() {
    assumeTrue("present".equals(System.getProperty("tamga.test.jna")));

    JnaSupport.Loaded<MacApi> loaded = JnaSupport.load(getClass().getClassLoader(),
        "com.sun.jna.platform.mac.IOKit", ExplodingApi.class.getName(), MacApi.class);

    assertThat(loaded.api()).isNull();
    assertThat(loaded.isAbsent()).isFalse();
    assertThat(loaded.hint()).isEqualTo(JnaSupport.INIT_HINT);
    assertThat(Collections.singletonList(loaded)).hasSize(1);
  }
}
