package sh.tamga.sdk.fingerprint;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import sh.tamga.sdk.model.Fingerprint;

/**
 * Detects a machine fingerprint from its hardware.
 *
 * <p>Immutable: every configuring method returns a new detector, so one can be shared. The
 * detection itself is a blocking call that takes a few milliseconds and reads local files or makes
 * local OS calls only. It makes no network call and starts no process. Do not run it on a UI thread
 * or an event loop.
 *
 * <h2>One source per fingerprint</h2>
 *
 * <p>The fingerprint is the hash of exactly one source's value, never a combination, so replacing a
 * network adapter does not cost a seat when the fingerprint came from the disk. The
 * {@linkplain HardwareFingerprint#source() source} and its
 * {@linkplain HardwareFingerprint#strength() strength} come back with the value.
 *
 * <h2>Default order</h2>
 *
 * <p>The first usable source wins.
 *
 * <ul>
 *   <li>Windows: {@code smbios-system-uuid}, {@code smbios-serial}, {@code boot-disk-serial},
 *       {@code permanent-mac}, then {@code os-machine-id}.
 *   <li>macOS: {@code platform-uuid}, {@code smbios-serial}, then {@code os-machine-id} (which
 *       does not exist on macOS).
 *   <li>Linux: {@code boot-disk-serial}, {@code permanent-mac}, then {@code os-machine-id}.
 *   <li>Android: {@code os-machine-id} only, which needs the application context.
 * </ul>
 *
 * <p>{@code os-machine-id} is tried only after {@link #allowOsInstallIds(boolean)
 * allowOsInstallIds(true)}, because a plain disk image copies it to the clone. The Linux default
 * never reads the SMBIOS UUID, because it is readable by root only and a root run and a user run
 * would otherwise produce different fingerprints; a root service pins it with
 * {@link #sources(Source...)}.
 *
 * <h2>Pinning</h2>
 *
 * <p>{@link #sources(Source...)} replaces the default order: only the listed sources are tried, in
 * the given order. The recommended practice is to store the first result's
 * {@code source().label()} in the application's config and detect with
 * {@code sources(Source.fromLabel(saved))} from then on. That prevents a later source switch, for
 * example a disk that gains a serial, and does not weaken clone resistance, because the value is
 * always re-read from the hardware.
 *
 * <p>Pinning {@link Source#OS_MACHINE_ID} requires {@code allowOsInstallIds(true)} as well, and an
 * empty or repeating pin is refused. All three are caller mistakes, reported as
 * {@link IllegalArgumentException} when {@link #detect()} runs.
 */
public final class Detector {

  private static final Pattern NAMESPACE =
      Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

  private final String namespace;
  private final List<Source> pinned;
  private final boolean allowOsInstallIds;
  private final Object androidContext;
  private final Platform platform;
  private final PlatformReader reader;

  private Detector(String namespace, List<Source> pinned, boolean allowOsInstallIds,
      Object androidContext, Platform platform, PlatformReader reader) {
    this.namespace = namespace;
    this.pinned = pinned;
    this.allowOsInstallIds = allowOsInstallIds;
    this.androidContext = androidContext;
    this.platform = platform;
    this.reader = reader;
  }

  static Detector create(String namespace) {
    return create(namespace, null, null);
  }

  /** Creates a detector over a given platform and reader; tests inject both. */
  static Detector create(String namespace, Platform platform, PlatformReader reader) {
    validateNamespace(namespace);
    return new Detector(namespace, null, false, null, platform, reader);
  }

  /**
   * Replaces the default order: only these sources are tried, in this order.
   *
   * @param sources the sources to try, in order
   * @return a new detector
   */
  public Detector sources(Source... sources) {
    if (sources == null) {
      throw new NullPointerException("sources");
    }
    return sources(Arrays.asList(sources));
  }

  /**
   * Replaces the default order: only these sources are tried, in this order.
   *
   * @param sources the sources to try, in order
   * @return a new detector
   */
  public Detector sources(List<Source> sources) {
    if (sources == null) {
      throw new NullPointerException("sources");
    }
    List<Source> copy = new ArrayList<>(sources);
    if (copy.contains(null)) {
      throw new NullPointerException("sources must not contain null");
    }
    return new Detector(namespace, Collections.unmodifiableList(copy), allowOsInstallIds,
        androidContext, platform, reader);
  }

  /**
   * Allows {@link Source#OS_MACHINE_ID} as a last resort. Off by default, because a disk image
   * copies an OS-install id to the clone, so two machines would share one seat.
   *
   * @param allow whether an OS-install id may be used
   * @return a new detector
   */
  public Detector allowOsInstallIds(boolean allow) {
    return new Detector(namespace, pinned, allow, androidContext, platform, reader);
  }

  /**
   * Supplies the Android application {@code Context}, the only way to read
   * {@code Settings.Secure.ANDROID_ID}. Ignored off Android. What is kept is the context's
   * {@code getApplicationContext()}, not the context passed in, so a detector held in a field can
   * never keep an {@code Activity} alive.
   *
   * @param context an {@code android.content.Context}
   * @return a new detector
   */
  public Detector androidContext(Object context) {
    return new Detector(namespace, pinned, allowOsInstallIds,
        AndroidReader.applicationContext(context), platform, reader);
  }

  /**
   * Reads the first usable source and returns its fingerprint.
   *
   * @return the fingerprint, with the source and strength it came from
   * @throws NoUsableSourceException if no source produced a usable value; lists every one tried
   * @throws IllegalArgumentException if the pin is empty, repeats a source, or names
   *     {@link Source#OS_MACHINE_ID} without {@link #allowOsInstallIds(boolean)}
   */
  public HardwareFingerprint detect() {
    Platform actual = platform == null ? Platform.current() : platform;
    PlatformReader actualReader = reader == null
        ? PlatformReaders.forPlatform(actual, androidContext)
        : reader;
    List<Source> order = order(actual);
    String unavailable = pinned == null ? actualReader.unavailableHint() : null;
    if (unavailable != null) {
      // Nothing can be read here without the missing library, so nothing is tried: an empty list
      // and the hint, not one hinted failure per source.
      throw new NoUsableSourceException(new ArrayList<>(), unavailable);
    }
    List<SourceFailure> failures = new ArrayList<>();
    for (Source source : order) {
      ReadResult result = actualReader.read(source);
      if (result.isValue()) {
        return new HardwareFingerprint(hash(source, result.value()), source);
      }
      failures.add(result.failure());
    }
    throw new NoUsableSourceException(failures);
  }

  /** The context this detector holds, for the test that checks it is the application context. */
  Object androidContextForTest() {
    return androidContext;
  }

  /** The pin, for tests that check configuring leaves the original alone. */
  List<Source> pinnedForTest() {
    return pinned;
  }

  private List<Source> order(Platform actual) {
    if (pinned != null) {
      validatePin();
      return pinned;
    }
    List<Source> order = new ArrayList<>(defaultOrder(actual));
    if (allowOsInstallIds && actual != Platform.OTHER) {
      order.add(Source.OS_MACHINE_ID);
    }
    return order;
  }

  private void validatePin() {
    if (pinned.isEmpty()) {
      throw new IllegalArgumentException("An empty source pin would try nothing; omit sources()"
          + " to use the default order.");
    }
    Set<Source> seen = EnumSet.noneOf(Source.class);
    for (Source source : pinned) {
      if (!seen.add(source)) {
        throw new IllegalArgumentException("The source " + source.label()
            + " is pinned more than once.");
      }
    }
    if (seen.contains(Source.OS_MACHINE_ID) && !allowOsInstallIds) {
      throw new IllegalArgumentException("Pinning os-machine-id requires"
          + " allowOsInstallIds(true): OS-install ids are copied by a disk image, so using one"
          + " is an explicit opt-in.");
    }
  }

  /**
   * The default order without {@code os-machine-id}, which {@link #order} appends on opt-in. A
   * platform with no hardware source gets an empty list, and then nothing is tried.
   */
  private static List<Source> defaultOrder(Platform actual) {
    switch (actual) {
      case WINDOWS:
        return Arrays.asList(Source.SMBIOS_SYSTEM_UUID, Source.SMBIOS_SERIAL,
            Source.BOOT_DISK_SERIAL, Source.PERMANENT_MAC);
      case MACOS:
        return Arrays.asList(Source.PLATFORM_UUID, Source.SMBIOS_SERIAL);
      case LINUX:
        return Arrays.asList(Source.BOOT_DISK_SERIAL, Source.PERMANENT_MAC);
      case ANDROID:
        return Collections.emptyList();
      default:
        return Collections.emptyList();
    }
  }

  String hash(Source source, String value) {
    return Fingerprint.builder()
        .add("scheme", HardwareFingerprint.SCHEME)
        .add("ns", namespace)
        .add("source", source.label())
        .add("value", value)
        .build();
  }

  private static void validateNamespace(String namespace) {
    if (namespace == null || !NAMESPACE.matcher(namespace).matches()) {
      throw new InvalidNamespaceException();
    }
  }
}
