package sh.tamga.sdk.fingerprint;

import java.util.Arrays;

/**
 * The macOS sources: {@code IOPlatformUUID} and {@code IOPlatformSerialNumber}. Without JNA there
 * is no {@link MacApi}, and both are then {@code not-on-this-platform} with a hint.
 */
final class MacReader implements PlatformReader {

  private final MacApi api;
  private final String missingApiHint;

  MacReader(MacApi api, String missingApiHint) {
    this.api = api;
    this.missingApiHint = missingApiHint;
  }

  @Override
  public ReadResult read(Source source) {
    if (!Platform.MACOS.implementsSource(source)) {
      return ReadResult.ofFailure(source, Reason.NOT_ON_THIS_PLATFORM);
    }
    if (api == null) {
      return ReadResult.ofFailure(SourceFailure.notOnThisPlatform(source, missingApiHint));
    }
    try {
      if (source == Source.PLATFORM_UUID) {
        return ReadResult.of(source, text(api.platformUuid(), true));
      }
      return ReadResult.of(source, text(api.platformSerial(), false));
    } catch (NativeFailure e) {
      return ReadResult.of(source, e.toOutcome());
    }
  }

  private static Outcome text(String value, boolean uuid) {
    if (value == null) {
      return Outcome.ofReason(Reason.MISSING);
    }
    byte[] raw = Normalise.asciiBytes(value);
    if (raw == null) {
      return Outcome.ofReason(Reason.MISSING);
    }
    try {
      return Outcome.gated(uuid ? Normalise.uuidText(raw) : Normalise.serial(raw));
    } finally {
      Arrays.fill(raw, (byte) 0);
    }
  }
}
