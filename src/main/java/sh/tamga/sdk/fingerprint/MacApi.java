package sh.tamga.sdk.fingerprint;

/**
 * The macOS IOKit reads the reader needs. Each method returns the raw string or {@code null} when
 * the property does not exist.
 */
interface MacApi {

  /** {@code IOPlatformUUID} of the {@code IOPlatformExpertDevice}. */
  String platformUuid() throws NativeFailure;

  /** {@code IOPlatformSerialNumber} of the {@code IOPlatformExpertDevice}. */
  String platformSerial() throws NativeFailure;
}
