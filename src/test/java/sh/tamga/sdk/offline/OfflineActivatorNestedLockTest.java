package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import sh.tamga.sdk.testing.TestKeySets;

/** A36c: a path that holds the state lock never takes it a second time on its own account. */
class OfflineActivatorNestedLockTest {

  private static final long EIGHT_DAYS = 8L * 24 * 60 * 60;
  private static final Duration BOUND = Duration.ofSeconds(2);

  /**
   * A real file backend that first runs a hook (another process's work) before each lock section.
   * It is also non-reentrant for the calling thread, as the {@link StateBackend} contract allows:
   * a nested section is a failure, not a stall.
   */
  private static final class BeforeLockHook implements StateBackend {
    private final FileStateBackend inner;
    private Runnable hook;
    private final ThreadLocal<Boolean> inside = new ThreadLocal<>();

    BeforeLockHook(FileStateBackend inner) {
      this.inner = inner;
    }

    @Override
    public byte[] load() throws IOException {
      return inner.load();
    }

    @Override
    public void store(byte[] sealedRecord) throws IOException {
      inner.store(sealedRecord);
    }

    @Override
    public <T> T exclusive(Critical<T> action) throws IOException {
      if (inside.get() != null) {
        throw new IllegalStateException("exclusive() entered again by the thread holding it");
      }
      // Another process gets in between the caller's unlocked read and its locked section.
      Runnable once = hook;
      hook = null;
      if (once != null) {
        once.run();
      }
      return inner.exclusive(() -> {
        inside.set(Boolean.TRUE);
        try {
          return action.run();
        } finally {
          inside.remove();
        }
      });
    }
  }

  /** A stale receipt, a seat installed again, and a second activator on the same directory. */
  private static final class Scenario {
    final BeforeLockHook backend;
    final Fixture fx;
    final OfflineActivator other;

    Scenario(Path dir) {
      this.backend = new BeforeLockHook(FileStateBackend.inDirectory(dir));
      this.fx = new Fixture(backend, true);
      this.other = new OfflineActivator(fx.config(FileStateBackend.inDirectory(dir),
          TestKeySets.active(fx.signer)).build());
      fx.install();
      fx.activator.createDeactivationReceipt();
      fx.clock.addAndGet(EIGHT_DAYS);
      fx.installOnMachine(Fixture.machine(1));
    }
  }

  @Test
  void handingBackAfterConcurrentHandBackOfStaleReceiptDoesNotStall(@TempDir Path dir) {
    Scenario s = new Scenario(dir);
    s.backend.hook = s.other::createDeactivationReceipt;

    DeactivationReceipt receipt = assertTimeoutPreemptively(BOUND,
        () -> s.fx.activator.createDeactivationReceipt());

    assertThat(receipt.jti()).isNotEmpty();
    assertThat(s.fx.activator.pendingReceipts()).hasSizeGreaterThanOrEqualTo(2);
  }

  @Test
  void listingStaleReceiptsInsideAnotherLockHolderDoesNotStall(@TempDir Path dir) {
    Scenario s = new Scenario(dir);
    s.backend.hook = s.other::createDeactivationReceipt;

    int listed = assertTimeoutPreemptively(BOUND,
        () -> s.fx.activator.pendingReceipts().size());

    assertThat(listed).isPositive();
  }

  @Test
  void showingTheLastReceiptAfterTheSeatWasHandedBackElsewhereDoesNotStall(@TempDir Path dir) {
    Scenario s = new Scenario(dir);
    s.other.createDeactivationReceipt();
    s.fx.clock.addAndGet(EIGHT_DAYS);

    DeactivationReceipt receipt = assertTimeoutPreemptively(BOUND,
        () -> s.fx.activator.createDeactivationReceipt());

    assertThat(receipt.createdAt()).isEqualTo(Fixture.START + 2 * EIGHT_DAYS);
  }
}
