package sh.tamga.sdk.example;

import java.util.ArrayList;
import java.util.List;
import sh.tamga.sdk.fingerprint.Detector;
import sh.tamga.sdk.fingerprint.HardwareFingerprint;
import sh.tamga.sdk.fingerprint.HardwareFingerprints;
import sh.tamga.sdk.fingerprint.NoUsableSourceException;
import sh.tamga.sdk.fingerprint.Source;
import sh.tamga.sdk.fingerprint.SourceFailure;

/**
 * Prints this machine's hardware fingerprint as {@code <fingerprint hex> <source label>} and
 * nothing else on standard output, so the same program can be run from every Tamga SDK on one
 * machine and the outputs compared.
 *
 * <pre>
 * ./gradlew -q fingerprintExample --args="&lt;account-uuid&gt; [flags]"
 * </pre>
 *
 * <p>The flags are {@code --allow-os-install-ids} and {@code --source=<label>}, repeatable.
 *
 * <p>Exit status 0 on success. When no source is usable the exit status is 1 and standard error
 * lists every source that was tried with its reason. A bad argument or namespace exits with 2.
 */
public final class DetectFingerprint {

  private static final int EXIT_NO_SOURCE = 1;
  private static final int EXIT_USAGE = 2;

  private DetectFingerprint() {
  }

  /**
   * Runs the example.
   *
   * @param args the account UUID, then any of {@code --allow-os-install-ids} and
   *     {@code --source=<label>} (repeatable; pins the order)
   */
  public static void main(String[] args) {
    if (args.length == 0) {
      usage("an account UUID is required");
      return;
    }
    boolean allowOsInstallIds = false;
    List<Source> pinned = new ArrayList<>();
    for (int i = 1; i < args.length; i++) {
      if ("--allow-os-install-ids".equals(args[i])) {
        allowOsInstallIds = true;
      } else if (args[i].startsWith("--source=")) {
        try {
          pinned.add(Source.fromLabel(args[i].substring("--source=".length())));
        } catch (IllegalArgumentException e) {
          usage(e.getMessage());
          return;
        }
      } else {
        usage("unknown argument");
        return;
      }
    }

    try {
      Detector detector = HardwareFingerprints.detector(args[0])
          .allowOsInstallIds(allowOsInstallIds);
      if (!pinned.isEmpty()) {
        detector = detector.sources(pinned);
      }
      HardwareFingerprint fingerprint = detector.detect();
      System.out.println(fingerprint.value() + " " + fingerprint.source().label());
    } catch (NoUsableSourceException e) {
      System.err.println("no usable fingerprint source:");
      e.reason().ifPresent(reason -> System.err.println("  " + reason.label()
          + e.hint().map(hint -> " - " + hint).orElse("")));
      for (SourceFailure failure : e.failures()) {
        System.err.println("  " + failure);
      }
      System.exit(EXIT_NO_SOURCE);
    } catch (IllegalArgumentException e) {
      usage(e.getMessage());
    }
  }

  private static void usage(String problem) {
    System.err.println(problem);
    System.err.println("usage: DetectFingerprint <account-uuid> [--allow-os-install-ids]"
        + " [--source=<label>]...");
    System.exit(EXIT_USAGE);
  }
}
