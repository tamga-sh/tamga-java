package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

/** A36: a re-minted receipt is never hidden, never runs on the raw clock, never repeats. */
class OfflineActivatorReceiptRemintTest {

  private static final long EIGHT_DAYS = 8L * 24 * 60 * 60;

  @Test
  void failedPersistStillReturnsTheReMintedReceipt() {
    FlakyBackend backend = new FlakyBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();
    final DeactivationReceipt first = fx.activator.createDeactivationReceipt();
    fx.clock.addAndGet(EIGHT_DAYS);
    backend.failStore = true;

    List<DeactivationReceipt> listed = fx.activator.pendingReceipts();
    DeactivationReceipt shown = fx.activator.createDeactivationReceipt();

    assertThat(listed).hasSize(1);
    assertThat(listed.get(0).jti()).isEqualTo(first.jti());
    assertThat(listed.get(0).createdAt()).isEqualTo(Fixture.START + EIGHT_DAYS);
    assertThat(shown.jti()).isEqualTo(first.jti());
    assertThat(shown.createdAt()).isEqualTo(Fixture.START + EIGHT_DAYS);
  }

  @Test
  void reMintedReceiptIsKeptForTheWholeWindow() {
    Fixture fx = new Fixture();
    fx.install();
    fx.activator.createDeactivationReceipt();
    fx.clock.addAndGet(EIGHT_DAYS);

    DeactivationReceipt once = fx.activator.pendingReceipts().get(0);
    fx.clock.addAndGet(60);
    DeactivationReceipt again = fx.activator.pendingReceipts().get(0);
    DeactivationReceipt shown = fx.activator.createDeactivationReceipt();

    assertThat(again.request().text()).isEqualTo(once.request().text());
    assertThat(shown.request().text()).isEqualTo(once.request().text());
  }

  @Test
  void reMintUsesTheTrustedTimeNotTheRawClock() {
    Fixture fx = new Fixture();
    fx.install();
    fx.activator.createDeactivationReceipt();
    fx.clock.addAndGet(EIGHT_DAYS);
    // The next installation moves the high-water mark to the new time; the clock then slips back
    // inside the rollback tolerance.
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    fx.activator.importBundle(fx.bundleFor(request).machineId(Fixture.machine(1)).build());
    fx.clock.addAndGet(-100);

    DeactivationReceipt shown = fx.activator.pendingReceipts().get(0);

    assertThat(shown.createdAt()).isEqualTo(Fixture.START + EIGHT_DAYS);
  }

  @Test
  void receiptStaysShowableWhileTheClockIsBehindTheTolerance() {
    Fixture fx = new Fixture();
    fx.install();
    fx.activator.createDeactivationReceipt();
    fx.clock.addAndGet(EIGHT_DAYS);
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    fx.activator.importBundle(fx.bundleFor(request).machineId(Fixture.machine(1)).build());
    fx.clock.addAndGet(-10_000);

    assertThat(fx.activator.pendingReceipts()).hasSize(1);
    assertThat(fx.activator.pendingReceipts().get(0).createdAt())
        .isEqualTo(Fixture.START + EIGHT_DAYS);
  }

  @Test
  void stateDamagedWhileWaitingForTheLockIsReportedNotHiddenByTheInMemoryFallback() {
    HookBackend backend = new HookBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();
    fx.activator.createDeactivationReceipt();
    fx.clock.addAndGet(EIGHT_DAYS);
    backend.beforeNextExclusive = () -> backend.inner.set(new byte[] {1, 2, 3});

    org.assertj.core.api.Assertions.assertThatThrownBy(() -> fx.activator.pendingReceipts())
        .isInstanceOf(OfflineException.class)
        .extracting(e -> ((OfflineException) e).code())
        .isEqualTo(OfflineException.Code.STATE_TAMPERED);
  }
}
