package sh.tamga.sdk.fingerprint;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

/**
 * The ordered fallback within one source ("X, then Y"): candidates are tried in order, a
 * candidate that does not exist is skipped, and the first existing candidate with a usable value
 * wins. If none is usable the reason is the first existing candidate's, or {@code missing} if
 * none exists.
 */
final class OrderedFallback {

  private OrderedFallback() {
  }

  /** Eager form over finished candidates; {@code null} is a candidate that does not exist. */
  static Outcome resolve(List<Outcome> candidates) {
    List<Supplier<Outcome>> lazy = new ArrayList<>();
    for (Outcome candidate : candidates) {
      lazy.add(() -> candidate);
    }
    return resolveLazily(lazy);
  }

  /**
   * Lazy form: a later candidate is read only when every earlier one was unusable, so a board
   * serial is not touched when the system serial is good.
   */
  static Outcome resolveLazily(List<Supplier<Outcome>> candidates) {
    Outcome firstUnusable = null;
    for (Supplier<Outcome> candidate : candidates) {
      Outcome outcome = candidate.get();
      if (outcome == null) {
        continue;
      }
      if (outcome.isValue()) {
        return outcome;
      }
      if (firstUnusable == null) {
        firstUnusable = outcome;
      }
    }
    return firstUnusable != null ? firstUnusable : Outcome.ofReason(Reason.MISSING);
  }
}
