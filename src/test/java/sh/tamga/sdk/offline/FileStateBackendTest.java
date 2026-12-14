package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class FileStateBackendTest {

  private static final boolean POSIX =
      java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

  @TempDir
  Path dir;

  @Test
  void loadsNothingBeforeTheFirstStoreAndRoundTripsAfter() throws IOException {
    FileStateBackend backend = FileStateBackend.inDirectory(dir.resolve("a").resolve("b"));

    assertThat(backend.load()).isNull();
    backend.store(new byte[] {1, 2, 3});

    assertThat(backend.load()).containsExactly(1, 2, 3);
    backend.store(new byte[] {9});
    assertThat(backend.load()).containsExactly(9);
    assertThat(backend.path().getFileName().toString()).isEqualTo("offline-state-java-v1.bin");
  }

  @Test
  void defaultFileNameIsNamedForThisSdkSoNoTwoLibrariesShareOneFile() {
    // Wire contract between the SDKs (spec A43): offline-state-<sdk>-v1.bin, one name per SDK.
    assertThat(FileStateBackend.FILE_NAME).isEqualTo("offline-state-java-v1.bin");
    assertThat(FileStateBackend.inDirectory(dir).path().getFileName().toString())
        .isEqualTo("offline-state-java-v1.bin");
    FileStateBackend.withDefaultDirectory(Fixture.ACCOUNT, Fixture.PRODUCT).ifPresent(
        b -> assertThat(b.path().getFileName().toString())
            .isEqualTo("offline-state-java-v1.bin"));
  }

  @Test
  void createsOwnerOnlyFileAndDirectoryButLeavesAnExistingDirectoryAlone() throws IOException {
    assumeTrue(POSIX);
    Path fresh = dir.resolve("fresh");
    FileStateBackend backend = FileStateBackend.inDirectory(fresh);

    backend.store(new byte[] {1});

    assertThat(Files.getPosixFilePermissions(fresh)).isEqualTo(perms("rwx------"));
    assertThat(Files.getPosixFilePermissions(backend.path())).isEqualTo(perms("rw-------"));

    Path existing = Files.createDirectory(dir.resolve("existing"));
    Files.setPosixFilePermissions(existing, perms("rwxr-xr-x"));
    FileStateBackend other = FileStateBackend.inDirectory(existing);
    other.store(new byte[] {1});
    assertThat(Files.getPosixFilePermissions(existing)).isEqualTo(perms("rwxr-xr-x"));
  }

  private static Set<PosixFilePermission> perms(String text) {
    return java.nio.file.attribute.PosixFilePermissions.fromString(text);
  }

  @Test
  void storeLeavesNoTempFileBehind() throws IOException {
    FileStateBackend backend = FileStateBackend.inDirectory(dir);

    backend.store(new byte[] {1});
    backend.store(new byte[] {2});

    try (java.util.stream.Stream<Path> entries = Files.list(dir)) {
      assertThat(entries.map(p -> p.toFile().getName())).containsExactly(
          FileStateBackend.FILE_NAME);
    }
  }

  @Test
  void symlinkAtTheStatePathIsCorruptOnLoadAndReplacedAsLinkOnStore()
      throws IOException {
    assumeTrue(POSIX);
    Path target = Files.write(dir.resolve("elsewhere"), new byte[] {7});
    Path link = dir.resolve(FileStateBackend.FILE_NAME);
    Files.createSymbolicLink(link, target);
    FileStateBackend backend = FileStateBackend.inDirectory(dir);

    assertThatThrownBy(backend::load).isInstanceOf(StateBackend.CorruptStateException.class)
        .hasMessageContaining("symbolic link");
    backend.store(new byte[] {1});

    assertThat(Files.isSymbolicLink(link)).isFalse();
    assertThat(backend.load()).containsExactly(1);
    assertThat(Files.readAllBytes(target)).containsExactly(7);
  }

  @Test
  void danglingSymlinkIsAlsoReplaced() throws IOException {
    assumeTrue(POSIX);
    Path link = dir.resolve(FileStateBackend.FILE_NAME);
    Files.createSymbolicLink(link, dir.resolve("nowhere"));
    FileStateBackend backend = FileStateBackend.inDirectory(dir);

    assertThatThrownBy(backend::load).isInstanceOf(StateBackend.CorruptStateException.class);
    backend.store(new byte[] {2});

    assertThat(backend.load()).containsExactly(2);
    assertThat(Files.exists(dir.resolve("nowhere"))).isFalse();
  }

  @Test
  void recoveryFromSymlinkWorksThroughTheActivator() throws IOException {
    assumeTrue(POSIX);
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    Files.createSymbolicLink(backend.path(), dir.resolve("nowhere"));
    Fixture fx = new Fixture(backend, true);

    assertThatThrownBy(() -> fx.activator.status()).isInstanceOf(OfflineException.class)
        .extracting(e -> ((OfflineException) e).code())
        .isEqualTo(OfflineException.Code.STATE_TAMPERED);
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);

    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.PENDING);
    assertThat(fx.activator.pendingRequest().get().text()).isEqualTo(request.text());
  }

  @Test
  void theStateDirectoryIsMadeAbsoluteWhenTheBackendIsBuilt() {
    FileStateBackend backend = FileStateBackend.inDirectory(Paths.get("relative", "state"));

    assertThat(backend.path().isAbsolute()).isTrue();
    assertThat(backend.path().endsWith(Paths.get("relative", "state",
        FileStateBackend.FILE_NAME))).isTrue();
  }

  @Test
  void exclusiveSectionsSerialiseReadModifyWriteAcrossThreadsAndBackends() throws Exception {
    FileStateBackend first = FileStateBackend.inDirectory(dir);
    FileStateBackend second = FileStateBackend.inDirectory(dir);
    first.store(new byte[] {0});
    AtomicInteger errors = new AtomicInteger();
    Runnable increment = () -> {
      for (FileStateBackend backend : new FileStateBackend[] {first, second}) {
        try {
          backend.exclusive(() -> {
            try {
              byte[] current = backend.load();
              backend.store(new byte[] {(byte) (current[0] + 1)});
            } catch (IOException e) {
              errors.incrementAndGet();
            }
            return null;
          });
        } catch (IOException e) {
          errors.incrementAndGet();
        }
      }
    };
    Thread[] threads = new Thread[4];
    for (int i = 0; i < threads.length; i++) {
      threads[i] = new Thread(() -> {
        for (int n = 0; n < 15; n++) {
          increment.run();
        }
      });
      threads[i].start();
    }
    for (Thread thread : threads) {
      thread.join();
    }

    assertThat(errors.get()).isZero();
    assertThat(first.load()[0]).isEqualTo((byte) (4 * 15 * 2));
  }

  @Test
  void exclusiveLeavesTheLockFileOwnerOnly() throws IOException {
    FileStateBackend backend = FileStateBackend.inDirectory(dir.resolve("sub"));

    String result = backend.exclusive(() -> "ran");

    assertThat(result).isEqualTo("ran");
    Path lock = dir.resolve("sub").resolve(FileStateBackend.LOCK_NAME);
    assertThat(lock).exists();
    if (POSIX) {
      assertThat(Files.getPosixFilePermissions(lock)).isEqualTo(perms("rw-------"));
    }
    backend.store(new byte[] {1});
    assertThat(lock).exists();
  }

  @Test
  void storeOverDirectoryThroughTheActivatorFailsAsBackendErrorAndKeepsIt()
      throws IOException {
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    Path state = Files.createDirectory(backend.path());
    Fixture fx = new Fixture(backend, true);

    assertThatThrownBy(() -> fx.activator.createRequest(RequestKind.ACTIVATE))
        .isInstanceOf(OfflineException.class).extracting(e -> ((OfflineException) e).code())
        .isEqualTo(OfflineException.Code.STATE_BACKEND);
    assertThat(state).isDirectory();
  }

  @Test
  void fifoThroughTheActivatorIsTamperedAndStoreFailsKeepingIt() throws Exception {
    assumeTrue(POSIX);
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    Process process = new ProcessBuilder("mkfifo", backend.path().toString()).start();
    assumeTrue(process.waitFor() == 0);
    Fixture fx = new Fixture(backend, true);

    assertThatThrownBy(() -> fx.activator.status()).isInstanceOf(OfflineException.class)
        .extracting(e -> ((OfflineException) e).code())
        .isEqualTo(OfflineException.Code.STATE_TAMPERED);
    assertThatThrownBy(() -> fx.activator.createRequest(RequestKind.ACTIVATE))
        .isInstanceOf(OfflineException.class).extracting(e -> ((OfflineException) e).code())
        .isEqualTo(OfflineException.Code.STATE_BACKEND);
    assertThat(Files.isRegularFile(backend.path(), java.nio.file.LinkOption.NOFOLLOW_LINKS))
        .isFalse();
    assertThat(Files.exists(backend.path(), java.nio.file.LinkOption.NOFOLLOW_LINKS)).isTrue();
  }

  @Test
  void directoryAtTheStatePathIsCorruptOnLoadAndStoreNamesItAndKeepsIt()
      throws IOException {
    Path state = Files.createDirectory(dir.resolve(FileStateBackend.FILE_NAME));
    Files.write(state.resolve("precious"), new byte[] {1});
    FileStateBackend backend = FileStateBackend.inDirectory(dir);

    assertThatThrownBy(backend::load).isInstanceOf(StateBackend.CorruptStateException.class)
        .hasMessageContaining("directory");
    assertThatThrownBy(() -> backend.store(new byte[] {1})).isInstanceOf(IOException.class)
        .hasMessageContaining(state.toString()).hasMessageContaining("never deletes");
    assertThat(Files.exists(state.resolve("precious"))).isTrue();
  }

  @Test
  void fifoAtTheStatePathIsCorruptAndNeverOpened() throws Exception {
    assumeTrue(POSIX);
    Path fifo = dir.resolve(FileStateBackend.FILE_NAME);
    Process process = new ProcessBuilder("mkfifo", fifo.toString()).start();
    assumeTrue(process.waitFor() == 0);
    FileStateBackend backend = FileStateBackend.inDirectory(dir);

    assertThatThrownBy(backend::load).isInstanceOf(StateBackend.CorruptStateException.class);
  }

  @Test
  void fileOverTwoMebibytesIsCorruptAndExactlyTwoIsRead() throws IOException {
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    Files.write(backend.path(), new byte[FileStateBackend.MAX_STATE_BYTES]);
    assertThat(backend.load()).hasSize(FileStateBackend.MAX_STATE_BYTES);

    Files.write(backend.path(), new byte[FileStateBackend.MAX_STATE_BYTES + 1]);

    assertThatThrownBy(backend::load).isInstanceOf(StateBackend.CorruptStateException.class)
        .hasMessageContaining("2 MiB");
  }

  @Test
  void concurrentLegitimateStoreIsNeverReadAsCorrupt() throws Exception {
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    backend.store(new byte[] {0});
    AtomicBoolean stop = new AtomicBoolean();
    AtomicInteger failures = new AtomicInteger();
    Thread writer = new Thread(() -> {
      byte[] payload = new byte[64 * 1024];
      while (!stop.get()) {
        try {
          backend.store(payload);
        } catch (IOException e) {
          failures.incrementAndGet();
        }
      }
    });
    writer.start();
    try {
      for (int i = 0; i < 400; i++) {
        byte[] read = backend.load();
        assertThat(read).isNotNull();
        assertThat(read.length).isIn(1, 64 * 1024);
      }
    } finally {
      stop.set(true);
      writer.join();
    }
    assertThat(failures.get()).isZero();
  }

  @Test
  void storeSweepsOnlyItsOwnStaleTempFiles() throws IOException {
    Path stale = Files.write(dir.resolve(FileStateBackend.TEMP_PREFIX + "dead.tmp"),
        new byte[] {1});
    Path young = Files.write(dir.resolve(FileStateBackend.TEMP_PREFIX + "live.tmp"),
        new byte[] {1});
    final Path foreign = Files.write(dir.resolve("other.tmp"), new byte[] {1});
    Path foreignOld = Files.write(dir.resolve(".other.tmp"), new byte[] {1});
    long now = System.currentTimeMillis();
    Files.setLastModifiedTime(stale, FileTime.fromMillis(now - 120_000));
    Files.setLastModifiedTime(foreignOld, FileTime.fromMillis(now - 120_000));
    Files.setLastModifiedTime(young, FileTime.fromMillis(now - 10_000));

    FileStateBackend.inDirectory(dir).store(new byte[] {2});

    assertThat(Files.exists(stale)).isFalse();
    assertThat(Files.exists(young)).isTrue();
    assertThat(Files.exists(foreign)).isTrue();
    assertThat(Files.exists(foreignOld)).isTrue();
  }

  @Test
  void tempFileIsNeverReadAsTheState() throws IOException {
    Files.write(dir.resolve(FileStateBackend.TEMP_PREFIX + "crash.tmp"), new byte[] {5});

    assertThat(FileStateBackend.inDirectory(dir).load()).isNull();
  }

  @Test
  void sweepingMissingDirectoryIsHarmless() {
    FileStateBackend.sweepStaleTempFiles(dir.resolve("missing"), System.currentTimeMillis());
  }

  @Test
  void storeThatCannotWriteKeepsTheOldRecord() throws IOException {
    assumeTrue(POSIX);
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    backend.store(new byte[] {1});
    Files.setPosixFilePermissions(dir, perms("r-x------"));
    try {
      assumeTrue(!Files.isWritable(dir));

      assertThatThrownBy(() -> backend.store(new byte[] {2})).isInstanceOf(IOException.class);
      assertThat(backend.load()).containsExactly(1);
    } finally {
      Files.setPosixFilePermissions(dir, perms("rwx------"));
    }
    try (java.util.stream.Stream<Path> entries = Files.list(dir)) {
      assertThat(entries.count()).isEqualTo(1);
    }
  }

  @Test
  void retryTransientRetriesOnlyTransientFailuresUpToTheLimit() throws IOException {
    AtomicInteger calls = new AtomicInteger();

    String ok = FileStateBackend.retryTransient(5, 1, e -> true, () -> {
      if (calls.incrementAndGet() < 3) {
        throw new AccessDeniedException("busy");
      }
      return "done";
    });
    assertThat(ok).isEqualTo("done");
    assertThat(calls.get()).isEqualTo(3);

    calls.set(0);
    assertThatThrownBy(() -> FileStateBackend.retryTransient(5, 1, e -> true, () -> {
      calls.incrementAndGet();
      throw new AccessDeniedException("busy");
    })).isInstanceOf(AccessDeniedException.class);
    assertThat(calls.get()).isEqualTo(5);

    calls.set(0);
    assertThatThrownBy(() -> FileStateBackend.retryTransient(5, 1, e -> false, () -> {
      calls.incrementAndGet();
      throw new IOException("permanent");
    })).isInstanceOf(IOException.class);
    assertThat(calls.get()).isEqualTo(1);
  }

  @Test
  void renameFailuresAreTransientOnlyOnWindows() {
    boolean windows = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT)
        .startsWith("windows");

    assertThat(FileStateBackend.isTransientRenameFailure(new AccessDeniedException("x")))
        .isEqualTo(windows);
    assertThat(FileStateBackend.isTransientRenameFailure(new IOException("x"))).isFalse();
  }

  @Test
  void defaultDirectoriesFollowThePlatformConventions() {
    String xdg = dir.resolve("xdg").toString();
    String home = dir.resolve("home").toString();
    final String fallbackHome = dir.resolve("fallback").toString();
    String local = dir.resolve("local").toString();
    java.util.Map<String, String> env = new java.util.HashMap<>();
    env.put("HOME", home);
    env.put("XDG_DATA_HOME", xdg);
    env.put("LOCALAPPDATA", local);
    String acc = Fixture.ACCOUNT;
    String prod = Fixture.PRODUCT;

    assertThat(FileStateBackend.defaultDirectory(acc, prod, env::get, "Linux", "", false))
        .contains(Paths.get(xdg, "tamga", acc, prod));
    env.put("XDG_DATA_HOME", "relative/dir");
    assertThat(FileStateBackend.defaultDirectory(acc, prod, env::get, "Linux", "", false))
        .contains(Paths.get(home, ".local", "share", "tamga", acc, prod));
    env.remove("XDG_DATA_HOME");
    env.remove("HOME");
    assertThat(FileStateBackend.defaultDirectory(acc, prod, env::get, "Linux", fallbackHome,
        false)).contains(Paths.get(fallbackHome, ".local", "share", "tamga", acc, prod));
    assertThat(FileStateBackend.defaultDirectory(acc, prod, env::get, "Linux", "", false))
        .isEqualTo(Optional.empty());
    env.put("HOME", home);
    assertThat(FileStateBackend.defaultDirectory(acc, prod, env::get, "Mac OS X", "", false))
        .contains(Paths.get(home, "Library", "Application Support", "tamga", acc, prod));
    assertThat(FileStateBackend.defaultDirectory(acc, prod, env::get, "Windows 11", "", false))
        .contains(Paths.get(local, "tamga", acc, prod));
    env.remove("LOCALAPPDATA");
    assertThat(FileStateBackend.defaultDirectory(acc, prod, env::get, "Windows 11", "", false))
        .isEqualTo(Optional.empty());
    assertThat(FileStateBackend.defaultDirectory(acc, prod, env::get, "Linux", home, true))
        .isEqualTo(Optional.empty());
  }

  @Test
  void stateFileOverTheCapIsCorrupt() throws IOException {
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    Files.write(backend.path(), new byte[FileStateBackend.MAX_STATE_BYTES + 1]);

    assertThatThrownBy(backend::load)
        .isInstanceOf(StateBackend.CorruptStateException.class)
        .hasMessageContaining("2 MiB");
  }

  @Test
  void unreadableStateFileIsBackendErrorNotCorruption() throws IOException {
    assumeTrue(POSIX);
    FileStateBackend backend = FileStateBackend.inDirectory(dir);
    backend.store(new byte[] {1});
    Files.setPosixFilePermissions(backend.path(), perms("---------"));
    assumeTrue(!Files.isReadable(backend.path()), "running as a user who can read anything");
    try {
      assertThatThrownBy(backend::load).isInstanceOf(IOException.class)
          .isNotInstanceOf(StateBackend.CorruptStateException.class);
    } finally {
      Files.setPosixFilePermissions(backend.path(), perms("rw-------"));
    }
  }

  @Test
  void theTempSweepLeavesForeignAndRecentFilesAlone() throws IOException {
    Path foreign = Files.write(dir.resolve("notes.txt"), new byte[] {1});
    final Path recent = Files.write(dir.resolve(FileStateBackend.TEMP_PREFIX + "abc"
        + FileStateBackend.TEMP_SUFFIX), new byte[] {1});
    Path old = Files.write(dir.resolve(FileStateBackend.TEMP_PREFIX + "def"
        + FileStateBackend.TEMP_SUFFIX), new byte[] {1});
    Files.setLastModifiedTime(old, FileTime.fromMillis(0));

    FileStateBackend.sweepStaleTempFiles(dir, System.currentTimeMillis());

    assertThat(foreign).exists();
    assertThat(recent).exists();
    assertThat(old).doesNotExist();
    FileStateBackend.sweepStaleTempFiles(dir.resolve("missing"), System.currentTimeMillis());
  }

  @Test
  void macAndDarwinFallBackToTheUserHomeAndOtherwiseHaveNoDefault() {
    java.util.Map<String, String> none = new java.util.HashMap<>();
    final String userHome = dir.resolve("users-x").toString();

    assertThat(FileStateBackend.defaultDirectory(Fixture.ACCOUNT, Fixture.PRODUCT,
        none::get, "Mac OS X", userHome, false)).contains(Paths.get(userHome, "Library",
        "Application Support", "tamga", Fixture.ACCOUNT, Fixture.PRODUCT));
    assertThat(FileStateBackend.defaultDirectory(Fixture.ACCOUNT, Fixture.PRODUCT,
        none::get, "Darwin", userHome,
        false)).isPresent();
    assertThat(FileStateBackend.defaultDirectory(Fixture.ACCOUNT, Fixture.PRODUCT,
        none::get, "Mac OS X", "", false))
        .isEmpty();
  }

  @Test
  void theDefaultDirectoryEntryPointsAgreeWithEachOther() {
    Optional<Path> directory =
        FileStateBackend.defaultDirectory(Fixture.ACCOUNT, Fixture.PRODUCT);
    Optional<FileStateBackend> backend =
        FileStateBackend.withDefaultDirectory(Fixture.ACCOUNT, Fixture.PRODUCT);

    assertThat(backend.isPresent()).isEqualTo(directory.isPresent());
    directory.ifPresent(d -> assertThat(backend.get().path().getParent()).isEqualTo(d));
  }
}
