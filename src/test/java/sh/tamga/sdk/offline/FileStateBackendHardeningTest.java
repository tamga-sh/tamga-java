package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.nio.channels.ClosedByInterruptException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Review round 1: transient renames, ids in paths, lock keys and interrupt reporting. */
class FileStateBackendHardeningTest {

  @TempDir
  Path dir;

  @Test
  void windowsRetriesAnyRenameFailureWhateverLanguageItsReasonIsWrittenIn() {
    FileSystemException german = new FileSystemException("a", "b",
        "Der Prozess kann nicht auf die Datei zugreifen");

    assertThat(FileStateBackend.isTransientRenameFailure("Windows 11", german)).isTrue();
    assertThat(FileStateBackend.isTransientRenameFailure("Windows 11",
        new FileSystemException("a", "b", null))).isTrue();
  }

  @Test
  void missingTempFileIsNeverRetriedAndNeitherIsAnythingOffWindows() {
    FileSystemException failure = new FileSystemException("a", "b", "busy");

    assertThat(FileStateBackend.isTransientRenameFailure("Windows 11",
        new NoSuchFileException("a"))).isFalse();
    assertThat(FileStateBackend.isTransientRenameFailure("Windows 11", new IOException("x")))
        .isFalse();
    assertThat(FileStateBackend.isTransientRenameFailure("Linux", failure)).isFalse();
  }

  @Test
  void defaultDirectoryRefusesIdsThatAreNotCanonicalUuids() {
    assertThatThrownBy(() -> FileStateBackend.defaultDirectory("../../etc", Fixture.PRODUCT))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("accountId");
    assertThatThrownBy(() -> FileStateBackend.defaultDirectory(Fixture.ACCOUNT, "a/b"))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("productId");
    assertThatThrownBy(() -> FileStateBackend.defaultDirectory(null, Fixture.PRODUCT))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> FileStateBackend.withDefaultDirectory(Fixture.ACCOUNT, ".."))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void reEnteringTheLockFromTheHoldingThreadFailsLoudly() throws IOException {
    FileStateBackend backend = FileStateBackend.inDirectory(dir);

    assertThatThrownBy(() -> backend.exclusive(() -> {
      try {
        return backend.exclusive(() -> "nested");
      } catch (IOException e) {
        throw new IllegalStateException("unexpected", e);
      }
    })).isInstanceOf(IllegalStateException.class).hasMessageContaining("again");

    assertThat(backend.exclusive(() -> "free again")).isEqualTo("free again");
  }

  @Test
  void reEnteringThroughAnotherSpellingOfTheDirectoryFailsLoudlyToo() throws IOException {
    Path real = Files.createDirectory(dir.resolve("real"));
    Path link = dir.resolve("link");
    try {
      Files.createSymbolicLink(link, real);
    } catch (UnsupportedOperationException | IOException e) {
      assumeTrue(false, "symbolic links are not available");
    }
    FileStateBackend viaReal = FileStateBackend.inDirectory(real);
    FileStateBackend viaLink = FileStateBackend.inDirectory(link);

    assertThatThrownBy(() -> viaReal.exclusive(() -> {
      try {
        return viaLink.exclusive(() -> "nested");
      } catch (IOException e) {
        throw new IllegalStateException("unexpected", e);
      }
    })).isInstanceOf(IllegalStateException.class).hasMessageContaining("again");
  }

  @Test
  void twoSpellingsOfOneDirectoryExcludeEachOtherAcrossThreads() throws Exception {
    Path real = Files.createDirectory(dir.resolve("real2"));
    Path link = dir.resolve("link2");
    try {
      Files.createSymbolicLink(link, real);
    } catch (UnsupportedOperationException | IOException e) {
      assumeTrue(false, "symbolic links are not available");
    }
    FileStateBackend viaReal = FileStateBackend.inDirectory(real);
    FileStateBackend viaLink = FileStateBackend.withLockSettings(link, 300, 10,
        java.nio.channels.FileChannel::tryLock);
    java.util.concurrent.CountDownLatch held = new java.util.concurrent.CountDownLatch(1);
    java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
    Thread holder = new Thread(() -> {
      try {
        viaReal.exclusive(() -> {
          held.countDown();
          try {
            release.await();
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
          return null;
        });
      } catch (IOException e) {
        throw new IllegalStateException(e);
      }
    });
    holder.start();
    try {
      held.await();

      assertThatThrownBy(() -> viaLink.exclusive(() -> "ran"))
          .isInstanceOf(IOException.class).hasMessageContaining("Timed out");
    } finally {
      release.countDown();
      holder.join();
    }
    assertThat(viaLink.exclusive(() -> "ran")).isEqualTo("ran");
  }

  @Test
  void interruptWhileLockingIsReportedAsInterruptNotFilesystemFault()
      throws IOException {
    FileStateBackend backend = FileStateBackend.withLockSettings(dir, 300, 10, channel -> {
      throw new ClosedByInterruptException();
    });

    try {
      assertThatThrownBy(() -> backend.exclusive(() -> null))
          .isInstanceOf(InterruptedIOException.class)
          .hasMessageContaining("Interrupted")
          .hasMessageNotContaining("cannot lock");
      assertThat(Thread.currentThread().isInterrupted()).isTrue();
    } finally {
      Thread.interrupted();
    }
  }

  @Test
  void stateFileLoadsWhateverItsSizeUpToTheCap() throws IOException {
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    for (int size : new int[] {0, 1, 4096, 4097, 300_000}) {
      byte[] bytes = new byte[size];
      java.util.Arrays.fill(bytes, (byte) 7);
      Files.write(backend.path(), bytes);

      assertThat(backend.load()).isEqualTo(bytes);
    }
  }

  @Test
  void lockFileSwappedForAnotherOrRemovedAfterTheInspectionIsRefused() throws IOException {
    Path lock = Files.createFile(dir.resolve("lock-a"));
    java.nio.file.attribute.BasicFileAttributes before = Files.readAttributes(lock,
        java.nio.file.attribute.BasicFileAttributes.class);
    FileStateBackend.requireStillRegular(lock, before);
    FileStateBackend.requireStillRegular(lock, null);
    Path other = Files.createFile(dir.resolve("lock-b"));
    java.nio.file.attribute.BasicFileAttributes otherAttributes = Files.readAttributes(other,
        java.nio.file.attribute.BasicFileAttributes.class);
    assumeTrue(before.fileKey() != null, "the file system has no file keys");

    assertThatThrownBy(() -> FileStateBackend.requireStillRegular(lock, otherAttributes))
        .isInstanceOf(IOException.class).hasMessageContaining("changed");
    Files.delete(lock);
    assertThatThrownBy(() -> FileStateBackend.requireStillRegular(lock, before))
        .isInstanceOf(IOException.class).hasMessageContaining("changed");
    Files.createDirectory(lock);
    assertThatThrownBy(() -> FileStateBackend.requireStillRegular(lock, before))
        .isInstanceOf(IOException.class).hasMessageContaining("not a regular file");
  }

  /** A channel that reports a size smaller than what it then delivers, as a growing file does. */
  private static final class UnderReporting implements java.nio.channels.SeekableByteChannel {
    private final byte[] content;
    private final long reported;
    private int position;

    UnderReporting(byte[] content, long reported) {
      this.content = content;
      this.reported = reported;
    }

    @Override
    public int read(java.nio.ByteBuffer target) {
      if (position >= content.length) {
        return -1;
      }
      int count = Math.min(target.remaining(), content.length - position);
      target.put(content, position, count);
      position += count;
      return count;
    }

    @Override
    public long size() {
      return reported;
    }

    @Override
    public int write(java.nio.ByteBuffer source) {
      throw new UnsupportedOperationException();
    }

    @Override
    public long position() {
      return position;
    }

    @Override
    public java.nio.channels.SeekableByteChannel position(long newPosition) {
      throw new UnsupportedOperationException();
    }

    @Override
    public java.nio.channels.SeekableByteChannel truncate(long size) {
      throw new UnsupportedOperationException();
    }

    @Override
    public boolean isOpen() {
      return true;
    }

    @Override
    public void close() {
      // nothing to release
    }
  }

  @Test
  void fileThatGrewAfterItWasMeasuredIsStillReadWhole() throws IOException {
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    byte[] content = new byte[100_000];
    java.util.Arrays.fill(content, (byte) 9);

    assertThat(backend.readCapped(new UnderReporting(content, 10))).isEqualTo(content);
  }

  @Test
  void fileThatGrewPastTheCapIsCorruptNotTruncated() {
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    byte[] content = new byte[FileStateBackend.MAX_STATE_BYTES + 5];

    assertThatThrownBy(() -> backend.readCapped(new UnderReporting(content, 10)))
        .isInstanceOf(StateBackend.CorruptStateException.class);
  }

  @Test
  void regularStateFileThatFailsToOpenIsBackendErrorNotCorruption() throws IOException {
    FileStateBackend seed = FileStateBackend.inDirectory(dir);
    seed.store(new byte[] {1, 2, 3});
    FileStateBackend flaky = FileStateBackend.withOpener(dir, path -> {
      throw new IOException("Input/output error");
    });

    assertThatThrownBy(flaky::load).isInstanceOf(IOException.class)
        .isNotInstanceOf(StateBackend.CorruptStateException.class)
        .hasMessageContaining("Input/output");
    assertThat(seed.load()).containsExactly(1, 2, 3);
  }

  @Test
  void stateFileFailingToOpenBecauseSwappedForDirectoryIsCorruption()
      throws IOException {
    FileStateBackend seed = FileStateBackend.inDirectory(dir);
    seed.store(new byte[] {1});
    FileStateBackend swapped = FileStateBackend.withOpener(dir, path -> {
      Files.delete(path);
      Files.createDirectory(path);
      throw new IOException("Is a directory");
    });

    assertThatThrownBy(swapped::load).isInstanceOf(StateBackend.CorruptStateException.class);
  }

  @Test
  void activatorReportsUnopenableRegularStateFileAsBackendNotTampered()
      throws IOException {
    Fixture seeded = new Fixture(FileStateBackend.inDirectory(dir), true);
    seeded.activator.createRequest(RequestKind.ACTIVATE);
    FileStateBackend flaky = FileStateBackend.withOpener(dir, path -> {
      throw new IOException("Input/output error");
    });
    OfflineActivator activator = new OfflineActivator(seeded.config(flaky,
        sh.tamga.sdk.testing.TestKeySets.active(seeded.signer)).build());

    assertThatThrownBy(activator::status).isInstanceOf(OfflineException.class)
        .extracting(e -> ((OfflineException) e).code())
        .isEqualTo(OfflineException.Code.STATE_BACKEND);
    assertThatThrownBy(() -> activator.createRequest(RequestKind.ACTIVATE))
        .isInstanceOf(OfflineException.class)
        .extracting(e -> ((OfflineException) e).code())
        .isEqualTo(OfflineException.Code.STATE_BACKEND);
    assertThat(seeded.activator.pendingRequest()).isPresent();
  }

  @Test
  void lockOnDirectoryThatDoesNotExistYetCreatesItsWholeChain() throws IOException {
    Path deep = dir.resolve("a").resolve("b").resolve("c");
    FileStateBackend backend = FileStateBackend.inDirectory(deep);

    assertThat(backend.exclusive(() -> "ran")).isEqualTo("ran");

    assertThat(deep.resolve(FileStateBackend.LOCK_NAME)).exists();
  }

  @Test
  void interruptedWhileWaitingForTheInProcessLockIsReportedAsAnInterrupt() throws Exception {
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    java.util.concurrent.CountDownLatch held = new java.util.concurrent.CountDownLatch(1);
    java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
    Thread holder = new Thread(() -> {
      try {
        backend.exclusive(() -> {
          held.countDown();
          try {
            release.await();
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
          return null;
        });
      } catch (IOException e) {
        throw new IllegalStateException(e);
      }
    });
    holder.start();
    try {
      held.await();
      Thread.currentThread().interrupt();

      assertThatThrownBy(() -> backend.exclusive(() -> null))
          .isInstanceOf(InterruptedIOException.class);
      assertThat(Thread.currentThread().isInterrupted()).isTrue();
    } finally {
      Thread.interrupted();
      release.countDown();
      holder.join();
    }
  }

  @Test
  void interruptedDuringTheRenameRetryDelayGivesUpWithTheFailureAndKeepsTheFlag() {
    IOException failure = new IOException("busy");

    try {
      Thread.currentThread().interrupt();
      assertThatThrownBy(() -> FileStateBackend.retryTransient(3, 1_000, e -> true, () -> {
        throw failure;
      })).isSameAs(failure);
      assertThat(Thread.currentThread().isInterrupted()).isTrue();
    } finally {
      Thread.interrupted();
    }
  }

  @Test
  void stateFileThatVanishesWhileItFailsToOpenReportsTheOpenFailure() throws IOException {
    FileStateBackend seed = FileStateBackend.inDirectory(dir);
    seed.store(new byte[] {1});
    FileStateBackend vanishing = FileStateBackend.withOpener(dir, path -> {
      Files.delete(path);
      throw new IOException("gone");
    });

    assertThatThrownBy(vanishing::load).isInstanceOf(IOException.class)
        .isNotInstanceOf(StateBackend.CorruptStateException.class).hasMessage("gone");
  }

  @Test
  void sweepLeavesNamesThatOnlyHalfMatchAndTempNamedDirectories() throws IOException {
    Path prefixOnly = Files.write(dir.resolve(FileStateBackend.TEMP_PREFIX + "x.other"),
        new byte[] {1});
    Path suffixOnly = Files.write(dir.resolve("foreign" + FileStateBackend.TEMP_SUFFIX),
        new byte[] {1});
    Path directory = Files.createDirectory(dir.resolve(FileStateBackend.TEMP_PREFIX + "d"
        + FileStateBackend.TEMP_SUFFIX));
    for (Path entry : new Path[] {prefixOnly, suffixOnly, directory}) {
      Files.setLastModifiedTime(entry, java.nio.file.attribute.FileTime.fromMillis(0));
    }

    FileStateBackend.sweepStaleTempFiles(dir, System.currentTimeMillis());

    assertThat(prefixOnly).exists();
    assertThat(suffixOnly).exists();
    assertThat(directory).exists();
  }
}
