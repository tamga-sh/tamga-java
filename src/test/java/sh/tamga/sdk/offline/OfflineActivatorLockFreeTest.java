package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import sh.tamga.sdk.testing.TestKeySets;

/** A36b: reads and refusals never need the state lock, and receipts survive a lock failure. */
class OfflineActivatorLockFreeTest {

  private static final long EIGHT_DAYS = 8L * 24 * 60 * 60;

  private static OfflineException.Code codeOf(Throwable failure) {
    assertThat(failure).isInstanceOf(OfflineException.class);
    return ((OfflineException) failure).code();
  }

  @Test
  void staleReceiptsAreStillShownWhenTheLockCannotBeTaken() {
    CountingBackend backend = new CountingBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();
    final DeactivationReceipt first = fx.activator.createDeactivationReceipt();
    fx.clock.addAndGet(EIGHT_DAYS);
    backend.lockBroken = true;
    final int storesBefore = backend.stores;

    List<DeactivationReceipt> listed = fx.activator.pendingReceipts();
    DeactivationReceipt shown = fx.activator.createDeactivationReceipt();

    assertThat(listed).hasSize(1);
    assertThat(listed.get(0).jti()).isEqualTo(first.jti());
    assertThat(listed.get(0).createdAt()).isEqualTo(Fixture.START + EIGHT_DAYS);
    assertThat(listed.get(0).request().nonce()).isNotEqualTo(first.request().nonce());
    assertThat(shown.createdAt()).isEqualTo(Fixture.START + EIGHT_DAYS);
    assertThat(backend.stores).isEqualTo(storesBefore);
  }

  @Test
  void freshReceiptsNeedNoLockAtAll() {
    CountingBackend backend = new CountingBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();
    fx.activator.createDeactivationReceipt();
    backend.exclusives = 0;
    backend.lockBroken = true;

    assertThat(fx.activator.pendingReceipts()).hasSize(1);
    assertThat(fx.activator.createDeactivationReceipt().jti()).isNotEmpty();
    assertThat(backend.exclusives).isZero();
  }

  @Test
  void handingTheSeatBackStillNeedsTheLock() {
    CountingBackend backend = new CountingBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();
    backend.lockBroken = true;

    assertThatThrownBy(() -> fx.activator.createDeactivationReceipt()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_BACKEND));

    assertThat(fx.sealer().open(backend.inner.snapshot()).installed).isNotNull();
  }

  @Test
  void refusalsAndNoOpsNeverTakeTheLock() {
    CountingBackend backend = new CountingBackend();
    Fixture fx = new Fixture(backend, true);
    final String bundleWithoutPending = fx.bundleFor(new Fixture().activator
        .createRequest(RequestKind.ACTIVATE)).build();
    assertThatThrownBy(() -> fx.activator.importBundle(bundleWithoutPending)).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.NO_PENDING_REQUEST));
    assertThatThrownBy(() -> fx.activator.createRequest(RequestKind.RENEW)).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_MISSING));
    fx.activator.discardPending();
    fx.activator.clearDeactivationReceipt("01936f3e-0000-7000-8000-00000000c001");
    fx.install();
    final int exclusivesAfterInstall = backend.exclusives;
    assertThatThrownBy(() -> fx.activator.createRequest(RequestKind.ACTIVATE)).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.ALREADY_INSTALLED));
    fx.activator.discardPending();
    fx.activator.clearDeactivationReceipt("01936f3e-0000-7000-8000-00000000c001");

    assertThat(exclusivesAfterInstall).isPositive();
    assertThat(backend.exclusives).isEqualTo(exclusivesAfterInstall);
  }

  @Test
  void backendThatCannotLockStillShowsStaleReceipts(@TempDir Path dir) throws IOException {
    FileStateBackend plain = FileStateBackend.inDirectory(dir);
    Fixture fx = new Fixture(plain, true);
    fx.install();
    fx.activator.createDeactivationReceipt();
    fx.clock.addAndGet(EIGHT_DAYS);
    FileStateBackend noLocks = FileStateBackend.withLockSettings(dir, 200, 10,
        (FileChannel channel) -> {
          throw new IOException("No locks available");
        });
    OfflineActivator readOnlyView = new OfflineActivator(fx.config(noLocks,
        TestKeySets.active(fx.signer)).build());
    byte[] before = Files.readAllBytes(plain.path());

    List<DeactivationReceipt> listed = readOnlyView.pendingReceipts();

    assertThat(listed).hasSize(1);
    assertThat(listed.get(0).createdAt()).isEqualTo(Fixture.START + EIGHT_DAYS);
    assertThat(Files.readAllBytes(plain.path())).isEqualTo(before);
  }
}
