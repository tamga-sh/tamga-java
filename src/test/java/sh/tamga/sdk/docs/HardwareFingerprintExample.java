package sh.tamga.sdk.docs;

// README-EXAMPLE-START
import java.util.UUID;
import sh.tamga.sdk.TamgaClient;
import sh.tamga.sdk.fingerprint.HardwareFingerprint;
import sh.tamga.sdk.fingerprint.HardwareFingerprints;
import sh.tamga.sdk.fingerprint.NoUsableSourceException;
import sh.tamga.sdk.fingerprint.Source;
import sh.tamga.sdk.model.ActivationResult;
import sh.tamga.sdk.model.CreateMachineOptions;

/** The README's hardware-fingerprint example, kept compiling. */
public final class HardwareFingerprintExample {

  private HardwareFingerprintExample() {
  }

  /** First activation: detect with the defaults, activate, and remember where it came from. */
  static String firstActivation(TamgaClient client, String licenseId) {
    HardwareFingerprint fingerprint = client.detectFingerprint();
    ActivationResult result = client.activateMachine(fingerprint, licenseId, null);
    // Store this in your app's config; the machine id is result.machine().id().
    return fingerprint.source().label();
  }

  /** Every later launch: detect from the source you saved, so the source can never switch. */
  static HardwareFingerprint laterLaunch(UUID accountId, String savedLabel) {
    return HardwareFingerprints.detector(accountId)
        .sources(Source.fromLabel(savedLabel))
        .detect();
  }

  /** A root Linux service pins the SMBIOS UUID; the default order never reads it. */
  static HardwareFingerprint rootService(UUID accountId) {
    return HardwareFingerprints.detector(accountId)
        .sources(Source.SMBIOS_SYSTEM_UUID)
        .detect();
  }

  /** A container or an auto-scaled node has no hardware identity: say what identifies it. */
  static boolean hasHardwareIdentity(TamgaClient client) {
    try {
      client.detectFingerprint();
      return true;
    } catch (NoUsableSourceException e) {
      // e.failures() lists every source tried and why; use Fingerprint.builder() with a
      // deployment id instead.
      return false;
    }
  }
}
// README-EXAMPLE-END
