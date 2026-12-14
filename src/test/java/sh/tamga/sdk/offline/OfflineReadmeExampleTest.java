package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.testing.TestBundles;
import sh.tamga.sdk.testing.TestKeySets;
import sh.tamga.sdk.testing.TestSigningKey;

/** The README's "Offline activation" start-up flow, kept compiling and passing. */
class OfflineReadmeExampleTest {

  @TempDir
  Path dir;

  /** The README's start-up routine, verbatim apart from the demo's output. */
  static String startUp(OfflineActivator activator, MachineInfo machine) {
    OfflineStatus status;
    try {
      status = activator.status();
      if (status.state() == OfflineStatus.State.INSTALLED) {
        VerifiedOffline verified = activator.verifyInstalled();
        return "licensed until " + verified.bundle().expiresAt();
      }
    } catch (TamgaCheckoutException.LicenseFileExpiredException e) {
      // The files ran out: ask for a renewal (a pending one is carried again, never replaced).
      OfflineRequest renewal = activator.pendingRequest().isPresent()
          ? activator.pendingRequest().get()
          : activator.createRequest(RequestKind.RENEW);
      return "expired, carry " + renewal.fileName();
    } catch (OfflineException e) {
      if (e.code() != OfflineException.Code.STATE_TAMPERED) {
        throw e;  // STATE_BACKEND is transient (a lock wait, a busy disk): call again
      }
      // Damaged, foreign or tampered state, or a mis-set licence key: all look the same. An
      // activation request starts again from an empty record.
      status = OfflineStatus.none();
    }
    OfflineRequest request = status.state() == OfflineStatus.State.PENDING
        ? activator.pendingRequest().get()
        : activator.createRequest(RequestKind.ACTIVATE, machine);
    return "carry " + request.fileName();
  }

  @Test
  void expiredBundleAsksForARenewalAndKeepsAskingForTheSameOne() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    fx.activator.importBundle(fx.bundleFor(request).expiresAt(Fixture.START + 1000).build());
    fx.clock.set(Fixture.START + 5000);

    String first = startUp(fx.activator, MachineInfo.none());

    assertThat(first).startsWith("expired, carry tamga-renew-");
    assertThat(startUp(fx.activator, MachineInfo.none())).isEqualTo(first);
  }

  @Test
  void theFlowFromFirstStartToLicensedAndBackThroughTamperedState() throws Exception {
    TestSigningKey signer = TestSigningKey.generate();
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    OfflineActivator activator = new OfflineActivator(OfflineConfig.builder()
        .accountId(Fixture.ACCOUNT).productId(Fixture.PRODUCT).licenseKey(Fixture.KEY)
        .fingerprint(Fixture.FINGERPRINT).trustedKeys(TestKeySets.active(signer))
        .state(backend).pageBaseUrl("https://console.example.com").build());
    MachineInfo machine = MachineInfo.builder().hostname("press-03").cores(8).build();

    String first = startUp(activator, machine);
    assertThat(first).startsWith("carry tamga-activate-");
    assertThat(startUp(activator, machine)).isEqualTo(first);

    OfflineRequest request = activator.pendingRequest().get();
    assertThat(request.url()).startsWith("https://console.example.com/" + Fixture.ACCOUNT
        + "/activate#r=tor1.");
    String bundle = TestBundles.builder(signer).answering(request).build();
    Path file = Files.write(dir.resolve("answer.tamga"), bundle.getBytes(StandardCharsets.UTF_8));
    activator.importBundle(new String(Files.readAllBytes(file), StandardCharsets.UTF_8));

    assertThat(startUp(activator, machine)).startsWith("licensed until ");

    byte[] damaged = Files.readAllBytes(backend.path());
    damaged[damaged.length - 1] ^= 1;
    Files.write(backend.path(), damaged);

    assertThat(startUp(activator, machine)).startsWith("carry tamga-activate-");
    assertThat(activator.status().state()).isEqualTo(OfflineStatus.State.PENDING);
  }
}
