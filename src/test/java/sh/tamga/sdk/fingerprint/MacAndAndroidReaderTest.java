package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** The macOS and Android readers over stand-ins for the platform: they run on every OS. */
class MacAndAndroidReaderTest {

  private static MacApi mac(String uuid, String serial, NativeFailure failure) {
    return new MacApi() {
      @Override
      public String platformUuid() throws NativeFailure {
        if (failure != null) {
          throw failure;
        }
        return uuid;
      }

      @Override
      public String platformSerial() throws NativeFailure {
        if (failure != null) {
          throw failure;
        }
        return serial;
      }
    };
  }

  private static MacReader macReader(MacApi api) {
    return new MacReader(JnaSupport.Loaded.of(api));
  }

  @Test
  void macReadsAndNormalisesTheUuidAndTheSerial() {
    MacReader reader = macReader(
        mac(" 4C4C4544-0042-3510-8039-B7C04F594D32\n", " C02XYZ123 ", null));

    assertThat(reader.read(Source.PLATFORM_UUID).value())
        .isEqualTo("4c4c4544-0042-3510-8039-b7c04f594d32");
    assertThat(reader.read(Source.SMBIOS_SERIAL).value()).isEqualTo("C02XYZ123");
  }

  @Test
  void macRefusesPlaceholderAndReportsMissingProperty() {
    assertThat(macReader(mac("00000000-0000-0000-0000-000000000000", null, null))
        .read(Source.PLATFORM_UUID).failure().reason()).isEqualTo(Reason.PLACEHOLDER);
    assertThat(macReader(mac(null, null, null)).read(Source.SMBIOS_SERIAL).failure()
        .reason()).isEqualTo(Reason.MISSING);
    assertThat(macReader(mac("not a uuid", null, null)).read(Source.PLATFORM_UUID)
        .failure().reason()).isEqualTo(Reason.MISSING);
  }

  @Test
  void macMapsNativeFailureAndKeepsTheCode() {
    SourceFailure failure = macReader(mac(null, null, NativeFailure.other(-536870212)))
        .read(Source.PLATFORM_UUID).failure();

    assertThat(failure.reason()).isEqualTo(Reason.IO_ERROR);
    assertThat(failure.osErrorCode()).hasValue(-536870212);
  }

  @Test
  void macSourcesItDoesNotHaveAreUnavailableAndWithoutJnaTheOthersCarryTheHint() {
    MacReader withApi = macReader(mac("x", "y", null));
    MacReader without = new MacReader(JnaSupport.Loaded.absent());

    assertThat(withApi.read(Source.BOOT_DISK_SERIAL).failure().reason())
        .isEqualTo(Reason.NOT_ON_THIS_PLATFORM);
    assertThat(withApi.read(Source.OS_MACHINE_ID).failure().hint()).isEmpty();
    assertThat(without.read(Source.PLATFORM_UUID).failure().hint()).hasValue(JnaSupport.HINT);
    assertThat(without.read(Source.PERMANENT_MAC).failure().hint()).isEmpty();
  }

  /** Stand-ins for {@code android.content.Context} and friends, found by name. */
  public static class FakeContext {
    public FakeResolver getContentResolver() {
      return new FakeResolver();
    }

    public Object getApplicationContext() {
      return APPLICATION;
    }
  }

  private static final Object APPLICATION = new Object();

  /** Stand-in for {@code android.content.ContentResolver}. */
  public static class FakeResolver {
  }

  /** Stand-in for {@code android.provider.Settings.Secure}. */
  public static class FakeSecure {
    public static String getString(FakeResolver resolver, String name) {
      return "android_id".equals(name) ? "9774D56D682E549C" : null;
    }
  }

  /** A {@code Settings.Secure} that has no id. */
  public static class FakeSecureWithoutId {
    public static String getString(FakeResolver resolver, String name) {
      return null;
    }
  }

  /** A {@code Settings.Secure} whose id is a filler. */
  public static class FakeSecureWithFiller {
    public static String getString(FakeResolver resolver, String name) {
      return "0000000000000000";
    }
  }

  /** A {@code Settings.Secure} that refuses the read. */
  public static class FakeSecureThatRefuses {
    public static String getString(FakeResolver resolver, String name) {
      throw new SecurityException("refused");
    }
  }

  private static AndroidReader android(Object context, Class<?> secure) {
    return new AndroidReader(context, FakeContext.class.getName(), FakeResolver.class.getName(),
        secure.getName());
  }

  @Test
  void applicationContextIsPreferredWhenTheContextHasOne() {
    Detector detector = HardwareFingerprints.detector("0b9d2f3e-5c61-4a7e-9d84-2f1c7a6b3e90");
    FakeContext activity = new FakeContext();

    assertThat(AndroidReader.applicationContext(activity, FakeContext.class.getName()))
        .isSameAs(APPLICATION);
    assertThat(AndroidReader.applicationContext("plain", "no.such.Context")).isEqualTo("plain");
    assertThat(AndroidReader.applicationContext(null)).isNull();
    assertThat(AndroidReader.applicationContext(activity)).isSameAs(activity);
    assertThat(detector.androidContext(activity).androidContextForTest()).isSameAs(activity);
    assertThat(detector.androidContext(null).androidContextForTest()).isNull();
  }

  /** A context whose application context is not available. */
  public static class FakeContextWithoutApplication {
    public Object getApplicationContext() {
      return null;
    }
  }

  /** A context whose application-context lookup throws. */
  public static class FakeContextThatThrows {
    public Object getApplicationContext() {
      throw new IllegalStateException("not attached");
    }
  }

  /** A {@code Settings.Secure} whose id has a non-ASCII character. */
  public static class FakeSecureWithNonAscii {
    public static String getString(FakeResolver resolver, String name) {
      return "abc" + (char) 0xe9;
    }
  }

  @Test
  void contextWithoutApplicationContextOrWithFailingOneIsKeptAsGiven() {
    FakeContextWithoutApplication context = new FakeContextWithoutApplication();
    String name = FakeContextWithoutApplication.class.getName();

    assertThat(AndroidReader.applicationContext(context, name)).isSameAs(context);
    assertThat(AndroidReader.applicationContext("not a context", name))
        .isEqualTo("not a context");
  }

  @Test
  void applicationContextLookupFailuresFallBackToTheGivenContext() {
    FakeContextThatThrows throwing = new FakeContextThatThrows();
    String name = FakeContextThatThrows.class.getName();

    // The method itself throws: a reflective InvocationTargetException.
    assertThat(AndroidReader.applicationContext(throwing, name)).isSameAs(throwing);
    // The object is not an instance of the class: a RuntimeException from Method.invoke.
    assertThat(AndroidReader.applicationContext(new Object(), name)).isNotNull();
    // The class does not exist: a ClassNotFoundException.
    assertThat(AndroidReader.applicationContext(throwing, "no.such.Context")).isSameAs(throwing);
    // The class has no such method: a NoSuchMethodException.
    assertThat(AndroidReader.applicationContext(throwing, Object.class.getName()))
        .isSameAs(throwing);
  }

  @Test
  void androidNonAsciiIdIsMissing() {
    assertThat(android(new FakeContext(), FakeSecureWithNonAscii.class).read(Source.OS_MACHINE_ID)
        .failure().reason()).isEqualTo(Reason.MISSING);
  }

  @Test
  void macReaderBeforeJnaStartedAndOnPlatformsItDoesNotHave() {
    MacReader failed = new MacReader(JnaSupport.Loaded.failed());
    MacReader absent = new MacReader(JnaSupport.Loaded.absent());
    MacReader present = macReader(mac("x", "y", null));

    assertThat(failed.unavailableHint()).isNull();
    assertThat(absent.unavailableHint()).isEqualTo(JnaSupport.HINT);
    assertThat(present.unavailableHint()).isNull();
    SourceFailure init = failed.read(Source.PLATFORM_UUID).failure();
    assertThat(init.reason()).isEqualTo(Reason.IO_ERROR);
    assertThat(init.hint()).hasValue(JnaSupport.INIT_HINT);
    assertThat(failed.read(Source.BOOT_DISK_SERIAL).failure().reason())
        .isEqualTo(Reason.NOT_ON_THIS_PLATFORM);
  }

  @Test
  void androidReadsAndLowercasesTheAndroidId() {
    assertThat(android(new FakeContext(), FakeSecure.class).read(Source.OS_MACHINE_ID).value())
        .isEqualTo("9774d56d682e549c");
  }

  @Test
  void androidWithoutContextIsUnavailableWithHintAndOtherSourcesDoNotExist() {
    AndroidReader reader = new AndroidReader(null);

    SourceFailure osId = reader.read(Source.OS_MACHINE_ID).failure();
    assertThat(osId.reason()).isEqualTo(Reason.NOT_ON_THIS_PLATFORM);
    assertThat(osId.hint()).hasValue(AndroidReader.HINT);
    assertThat(reader.read(Source.BOOT_DISK_SERIAL).failure().hint()).isEmpty();
  }

  @Test
  void androidReportsNullPlaceholderRefusalAndBrokenPlatformSeparately() {
    assertThat(android(new FakeContext(), FakeSecureWithoutId.class).read(Source.OS_MACHINE_ID)
        .failure().reason()).isEqualTo(Reason.MISSING);
    assertThat(android(new FakeContext(), FakeSecureWithFiller.class).read(Source.OS_MACHINE_ID)
        .failure().reason()).isEqualTo(Reason.PLACEHOLDER);
    assertThat(android(new FakeContext(), FakeSecureThatRefuses.class).read(Source.OS_MACHINE_ID)
        .failure().reason()).isEqualTo(Reason.PERMISSION_DENIED);
    assertThat(new AndroidReader(new FakeContext()).read(Source.OS_MACHINE_ID).failure().reason())
        .as("the real android classes are not on this JVM").isEqualTo(Reason.IO_ERROR);
    assertThat(android("not a context", FakeSecure.class).read(Source.OS_MACHINE_ID).failure()
        .reason()).isEqualTo(Reason.IO_ERROR);
  }
}
