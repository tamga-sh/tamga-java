package sh.tamga.sdk.fingerprint;

import java.util.function.Supplier;

/**
 * The decisions around the Windows calls, as pure functions that run (and are tested) on every
 * operating system: how a buffer is negotiated, which return code means "too small", "nothing
 * there" or "failed", and how each of those becomes a reason. The JNA-bound methods only call the
 * OS and hand the raw return values to these.
 */
final class WindowsRetry {

  /** {@code ERROR_BAD_LENGTH}: reported when a call failed but left no error code behind. */
  private static final int ERROR_BAD_LENGTH = 24;

  private static final int ERROR_SUCCESS = 0;
  private static final int ERROR_INSUFFICIENT_BUFFER = 122;
  private static final int ERROR_BUFFER_OVERFLOW = 111;
  private static final int ERROR_MORE_DATA = 234;
  private static final int ERROR_NO_DATA = 232;
  private static final int GROWTH_FACTOR = 4;

  private WindowsRetry() {
  }

  /** What to do with a {@code GetAdaptersAddresses} return code. */
  enum Step {
    /** The buffer holds the adapters. */
    DONE,
    /** The buffer was too small; the call reported the size it needs. Try again. */
    GROW,
    /** There is no adapter at all: nothing eligible, which is {@code missing}, not an I/O error. */
    EMPTY,
    /** Any other code is a failure. */
    FAIL
  }

  static Step adapters(int result) {
    switch (result) {
      case ERROR_SUCCESS:
        return Step.DONE;
      case ERROR_BUFFER_OVERFLOW:
        return Step.GROW;
      case ERROR_NO_DATA:
        return Step.EMPTY;
      default:
        return Step.FAIL;
    }
  }

  /** The outcome of one call made with a buffer of a given size. */
  static final class Attempt<T> {
    private final Kind kind;
    private final T value;
    private final int needed;
    private final int error;

    private enum Kind { DONE, TOO_SMALL, FAIL }

    private Attempt(Kind kind, T value, int needed, int error) {
      this.kind = kind;
      this.value = value;
      this.needed = needed;
      this.error = error;
    }

    static <T> Attempt<T> done(T value) {
      return new Attempt<>(Kind.DONE, value, 0, 0);
    }

    /** The buffer was too small; {@code needed} is the size the OS asked for, or 0 if unknown. */
    static <T> Attempt<T> tooSmall(int needed) {
      return new Attempt<>(Kind.TOO_SMALL, null, needed, 0);
    }

    static <T> Attempt<T> fail(int error) {
      return new Attempt<>(Kind.FAIL, null, 0, error);
    }
  }

  static <T> Attempt<T> done(T value) {
    return Attempt.done(value);
  }

  static <T> Attempt<T> tooSmall(int needed) {
    return Attempt.tooSmall(needed);
  }

  /** One call into the OS with a buffer of the given size. */
  interface Query<T> {
    Attempt<T> run(int size) throws NativeFailure;
  }

  /**
   * Calls {@code query} with a growing buffer: the size the OS asked for when it said so, else four
   * times the last size, never beyond {@code max}, at most {@code retries} times.
   *
   * @throws NativeFailure when the call fails, or the buffer would have to exceed {@code max}
   */
  static <T> T negotiate(int initial, int max, int retries, Query<T> query)
      throws NativeFailure {
    int size = initial;
    for (int attempt = 0; attempt < retries; attempt++) {
      if (size <= 0 || size > max) {
        throw failure(ERROR_INSUFFICIENT_BUFFER);
      }
      Attempt<T> result = query.run(size);
      if (result.kind == Attempt.Kind.DONE) {
        return result.value;
      }
      if (result.kind == Attempt.Kind.FAIL) {
        throw failure(result.error);
      }
      int next = result.needed > size ? result.needed
          : (int) Math.min((long) size * GROWTH_FACTOR, max);
      if (next <= size) {
        throw failure(ERROR_INSUFFICIENT_BUFFER);
      }
      size = next;
    }
    throw failure(ERROR_INSUFFICIENT_BUFFER);
  }

  /** The failure for a Win32 error code; a failed call with code 0 is {@code ERROR_BAD_LENGTH}. */
  static NativeFailure failure(int code) {
    return NativeFailure.windows(code == 0 ? ERROR_BAD_LENGTH : code);
  }

  /**
   * The first buffer size for the firmware table, from the call that asks for its size.
   *
   * @throws NativeFailure when that call returned no size
   */
  static int firmwareInitialSize(int needed, int lastError) throws NativeFailure {
    if (needed <= 0) {
      throw failure(lastError);
    }
    return needed;
  }

  /** A {@code GetSystemFirmwareTable} result for a buffer of {@code size} bytes. */
  static <T> Attempt<T> firmware(int written, int size, int lastError, Supplier<T> data) {
    if (written <= 0) {
      return Attempt.fail(lastError);
    }
    if (written > size) {
      return Attempt.tooSmall(written);
    }
    return Attempt.done(data.get());
  }

  /** A {@code DeviceIoControl} result: "more data" and "insufficient buffer" mean grow. */
  static <T> Attempt<T> ioctl(boolean ok, int lastError, Supplier<T> data) {
    if (ok) {
      return Attempt.done(data.get());
    }
    boolean tooSmall = lastError == ERROR_MORE_DATA || lastError == ERROR_INSUFFICIENT_BUFFER;
    return tooSmall ? Attempt.tooSmall(0) : Attempt.fail(lastError);
  }

  /** A {@code GetAdaptersAddresses} result; {@code needed} is the size the call reported. */
  static <T> Attempt<T> adapterQuery(int result, int needed, Supplier<T> walk,
      Supplier<T> none) {
    switch (adapters(result)) {
      case DONE:
        return Attempt.done(walk.get());
      case GROW:
        return Attempt.tooSmall(needed);
      case EMPTY:
        return Attempt.done(none.get());
      default:
        return Attempt.fail(result);
    }
  }

  /**
   * A registry read: only a {@code REG_SZ} value is returned (anything else is {@code null}, the
   * same as absent), and {@code ERROR_MORE_DATA} asks for the length the call reported.
   */
  static <T> Attempt<T> registry(int result, boolean isString, int length, Supplier<T> data) {
    if (result == ERROR_SUCCESS) {
      return Attempt.done(isString ? data.get() : null);
    }
    return result == ERROR_MORE_DATA ? Attempt.tooSmall(length) : Attempt.fail(result);
  }
}
