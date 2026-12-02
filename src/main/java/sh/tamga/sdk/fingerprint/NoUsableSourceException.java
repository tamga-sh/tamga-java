package sh.tamga.sdk.fingerprint;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

/**
 * No source produced a usable value. Lists every source that was tried, in order, each with its
 * reason, so the caller can see whether to pin a different source, opt in to OS-install ids, or
 * switch to a custom fingerprint.
 *
 * <p>When this platform has nothing to try at all (an unsupported platform, or Android without
 * the OS-install opt-in), nothing was tried: {@link #failures()} is empty and {@link #reason()}
 * carries {@link Reason#NOT_ON_THIS_PLATFORM} for the error as a whole.
 *
 * <p>The message never contains a value read from the machine.
 */
public final class NoUsableSourceException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  /** Every source tried, in order. */
  private final ArrayList<SourceFailure> failures;

  /** What to do when nothing was tried because a library is missing, or {@code null}. */
  private final String hint;

  NoUsableSourceException(List<SourceFailure> failures) {
    this(failures, null);
  }

  NoUsableSourceException(List<SourceFailure> failures, String hint) {
    super(describe(failures, hint));
    this.failures = new ArrayList<>(failures);
    this.hint = hint;
  }

  /**
   * Returns the reason for the error as a whole, present only when nothing was tried because this
   * platform has no source to try; then it is {@link Reason#NOT_ON_THIS_PLATFORM}.
   *
   * @return the reason, or empty when sources were tried
   */
  public Optional<Reason> reason() {
    return failures.isEmpty() ? Optional.of(Reason.NOT_ON_THIS_PLATFORM) : Optional.empty();
  }

  /**
   * Returns every source that was tried, in the order it was tried.
   *
   * @return the failures, unmodifiable; empty when nothing was tried
   */
  public List<SourceFailure> failures() {
    return Collections.unmodifiableList(failures);
  }

  /**
   * Returns what to do about it when nothing was tried because a required library is missing: the
   * Maven coordinates of JNA on Windows and macOS. Empty otherwise.
   *
   * @return the hint, if any
   */
  public Optional<String> hint() {
    return Optional.ofNullable(hint);
  }

  private static String describe(List<SourceFailure> failures, String hint) {
    if (failures.isEmpty()) {
      if (hint != null) {
        return "No hardware fingerprint source to try on this platform (not-on-this-platform): "
            + hint;
      }
      return "No hardware fingerprint source to try on this platform (not-on-this-platform)."
          + " Nothing was tried; see Detector.allowOsInstallIds for Android, or use a custom"
          + " fingerprint.";
    }
    StringBuilder out = new StringBuilder("No usable hardware fingerprint source. Tried: ");
    for (int i = 0; i < failures.size(); i++) {
      if (i > 0) {
        out.append("; ");
      }
      out.append(failures.get(i));
    }
    return out.toString();
  }
}
