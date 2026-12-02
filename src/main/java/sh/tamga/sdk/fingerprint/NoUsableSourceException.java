package sh.tamga.sdk.fingerprint;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * No source produced a usable value. Lists every source that was tried, in order, each with its
 * reason, so the caller can see whether to pin a different source, opt in to OS-install ids, or
 * switch to a custom fingerprint.
 *
 * <p>The message never contains a value read from the machine.
 */
public final class NoUsableSourceException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final transient List<SourceFailure> failures;

  NoUsableSourceException(List<SourceFailure> failures) {
    super(describe(failures));
    this.failures = Collections.unmodifiableList(new ArrayList<>(failures));
  }

  /** Returns every source that was tried, in the order it was tried. */
  public List<SourceFailure> failures() {
    return failures;
  }

  private static String describe(List<SourceFailure> failures) {
    if (failures.isEmpty()) {
      return "No hardware fingerprint source is available on this platform, and no OS-install id"
          + " was allowed. See Detector.allowOsInstallIds.";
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
