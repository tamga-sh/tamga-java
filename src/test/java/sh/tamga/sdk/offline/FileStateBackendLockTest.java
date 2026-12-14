package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** A35 and A38: the lock file is safe, the wait is bounded and every error path honours it. */
class FileStateBackendLockTest {

  private static final long WAIT_MILLIS = 300;
  private static final long POLL_MILLIS = 10;
  /** The deadline must hold with a wide margin for a loaded CI machine, yet far below a hang. */
  private static final long GENEROUS_BOUND_MILLIS = 10_000;

  @TempDir
  Path dir;

  private FileStateBackend backend(FileStateBackend.LockAttempt attempt) {
    return FileStateBackend.withLockSettings(dir, WAIT_MILLIS, POLL_MILLIS, attempt);
  }

  private static long elapsedMillis(long startNanos) {
    return (System.nanoTime() - startNanos) / 1_000_000L;
  }

  @Test
  void lockHeldByAnotherChannelTimesOutWithBackendErrorNamingTheLockFile() throws IOException {
    FileStateBackend backend = backend(FileChannel::tryLock);
    backend.store(new byte[] {1});
    AtomicBoolean ran = new AtomicBoolean();

    try (FileChannel other = FileChannel.open(dir.resolve(FileStateBackend.LOCK_NAME),
        StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        FileLock held = other.lock()) {
      assertThat(held.isValid()).isTrue();
      long start = System.nanoTime();

      assertThatThrownBy(() -> backend.exclusive(() -> {
        ran.set(true);
        return null;
      })).isInstanceOf(IOException.class).hasMessageContaining(FileStateBackend.LOCK_NAME);

      assertThat(elapsedMillis(start)).isGreaterThanOrEqualTo(WAIT_MILLIS - 50)
          .isLessThan(GENEROUS_BOUND_MILLIS);
    }
    assertThat(ran).isFalse();
    assertThat(backend.exclusive(() -> "free again")).isEqualTo("free again");
  }

  @Test
  void overlappingLockExceptionHonoursTheDeadlineToo() throws IOException {
    AtomicInteger attempts = new AtomicInteger();
    FileStateBackend backend = backend(channel -> {
      attempts.incrementAndGet();
      throw new OverlappingFileLockException();
    });
    long start = System.nanoTime();

    assertThatThrownBy(() -> backend.exclusive(() -> "never"))
        .isInstanceOf(IOException.class);

    assertThat(elapsedMillis(start)).isGreaterThanOrEqualTo(WAIT_MILLIS - 50)
        .isLessThan(GENEROUS_BOUND_MILLIS);
    assertThat(attempts.get()).isGreaterThan(1);
  }

  @Test
  void busyAnswerIsRetriedUntilTheLockIsFree() throws IOException {
    AtomicInteger attempts = new AtomicInteger();
    FileStateBackend backend = backend(channel ->
        attempts.incrementAndGet() < 4 ? null : channel.tryLock());

    assertThat(backend.exclusive(() -> "got it")).isEqualTo("got it");
    assertThat(attempts.get()).isEqualTo(4);
  }

  @Test
  void filesystemThatCannotLockFailsClosedWithoutWaitingOrRunning() {
    AtomicBoolean ran = new AtomicBoolean();
    FileStateBackend backend = backend(channel -> {
      throw new IOException("No locks available");
    });
    long start = System.nanoTime();

    assertThatThrownBy(() -> backend.exclusive(() -> {
      ran.set(true);
      return null;
    })).isInstanceOf(IOException.class).hasMessageContaining("cannot lock")
        .hasMessageContaining(FileStateBackend.LOCK_NAME).hasCauseInstanceOf(IOException.class);

    assertThat(ran).isFalse();
    assertThat(elapsedMillis(start)).isLessThan(WAIT_MILLIS);
  }

  @Test
  void secondThreadInTheSameProcessWaitsAtMostTheDeadline() throws Exception {
    FileStateBackend holder = backend(FileChannel::tryLock);
    FileStateBackend waiter = backend(FileChannel::tryLock);
    CountDownLatch inside = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    AtomicReference<Throwable> holderFailure = new AtomicReference<>();
    Thread thread = new Thread(() -> {
      try {
        holder.exclusive(() -> {
          inside.countDown();
          try {
            release.await();
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
          return null;
        });
      } catch (IOException | RuntimeException e) {
        holderFailure.set(e);
      }
    });
    thread.start();
    try {
      assertThat(inside.await(10, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
      long start = System.nanoTime();

      assertThatThrownBy(() -> waiter.exclusive(() -> "never"))
          .isInstanceOf(IOException.class).hasMessageContaining(FileStateBackend.LOCK_NAME);

      assertThat(elapsedMillis(start)).isGreaterThanOrEqualTo(WAIT_MILLIS - 50)
          .isLessThan(GENEROUS_BOUND_MILLIS);
    } finally {
      release.countDown();
      thread.join();
    }
    assertThat(holderFailure.get()).isNull();
  }

  @Test
  void interruptionWhileWaitingFailsWithAnInterruptedErrorAndKeepsTheFlag() throws Exception {
    FileStateBackend backend = backend(channel -> null);
    AtomicReference<Throwable> failure = new AtomicReference<>();
    AtomicBoolean flagKept = new AtomicBoolean();
    Thread thread = new Thread(() -> {
      try {
        backend.exclusive(() -> "never");
      } catch (IOException | RuntimeException e) {
        failure.set(e);
        flagKept.set(Thread.currentThread().isInterrupted());
      }
    });
    thread.start();
    thread.interrupt();
    thread.join(GENEROUS_BOUND_MILLIS);

    assertThat(failure.get()).isInstanceOf(InterruptedIOException.class);
    assertThat(flagKept).isTrue();
  }

  @Test
  void symbolicLinkAtTheLockPathIsNeverFollowed() throws IOException {
    Path target = Files.write(dir.resolve("elsewhere"), new byte[] {7});
    try {
      Files.createSymbolicLink(dir.resolve(FileStateBackend.LOCK_NAME), target);
    } catch (UnsupportedOperationException | IOException e) {
      assumeTrue(false, "no symbolic links here");
    }
    FileStateBackend backend = backend(FileChannel::tryLock);
    AtomicBoolean ran = new AtomicBoolean();

    assertThatThrownBy(() -> backend.exclusive(() -> {
      ran.set(true);
      return null;
    })).isInstanceOf(IOException.class).hasMessageContaining(FileStateBackend.LOCK_NAME);

    assertThat(ran).isFalse();
    assertThat(Files.readAllBytes(target)).containsExactly(7);
  }

  @Test
  void directoryAtTheLockPathIsRefusedAndKept() throws IOException {
    Path lock = Files.createDirectory(dir.resolve(FileStateBackend.LOCK_NAME));
    FileStateBackend backend = backend(FileChannel::tryLock);

    assertThatThrownBy(() -> backend.exclusive(() -> "never"))
        .isInstanceOf(IOException.class).hasMessageContaining(FileStateBackend.LOCK_NAME);

    assertThat(lock).isDirectory();
  }

  @Test
  void lockFileLeftBehindIsReusedAndNeverBlocksLaterRun() throws IOException {
    FileStateBackend first = backend(FileChannel::tryLock);
    first.exclusive(() -> null);
    assertThat(dir.resolve(FileStateBackend.LOCK_NAME)).exists();

    FileStateBackend second = backend(FileChannel::tryLock);

    assertThat(second.exclusive(() -> "ok")).isEqualTo("ok");
  }

  @Test
  void interruptionWhileWaitingForAnotherThreadInTheProcessFailsWithAnInterruptedError()
      throws Exception {
    FileStateBackend holder = backend(FileChannel::tryLock);
    FileStateBackend waiter = FileStateBackend.withLockSettings(dir, GENEROUS_BOUND_MILLIS,
        POLL_MILLIS, FileChannel::tryLock);
    CountDownLatch inside = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    Thread holding = new Thread(() -> {
      try {
        holder.exclusive(() -> {
          inside.countDown();
          try {
            release.await();
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
          return null;
        });
      } catch (IOException e) {
        Thread.currentThread().interrupt();
      }
    });
    holding.start();
    AtomicReference<Throwable> failure = new AtomicReference<>();
    Thread waiting = new Thread(() -> {
      try {
        waiter.exclusive(() -> "never");
      } catch (IOException | RuntimeException e) {
        failure.set(e);
      }
    });
    try {
      assertThat(inside.await(10, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
      waiting.start();
      waiting.interrupt();
      waiting.join(GENEROUS_BOUND_MILLIS);
    } finally {
      release.countDown();
      holding.join();
    }

    assertThat(failure.get()).isInstanceOf(InterruptedIOException.class);
  }
}
