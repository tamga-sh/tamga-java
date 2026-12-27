package sh.tamga.sdk.offline;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedByInterruptException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * Keeps the sealed record in one file, written atomically: a temp file in the same directory,
 * {@code fsync}, then an atomic rename. On POSIX file systems the file is mode {@code 0600} and a
 * directory this backend has to create is {@code 0700}; a directory that already exists keeps its
 * owner's mode, so whoever passes a directory owns its permissions.
 *
 * <p>The state path is never followed through a symbolic link, and a directory or other
 * non-regular entry there is neither read nor replaced nor deleted: {@link #load} reports it as
 * corrupt state ({@code STATE_TAMPERED}) and {@link #store} fails with a message naming the path,
 * so the owner removes it by hand. Reads are capped at 2 MiB. A temp file a crash left behind is
 * never read, and the next write removes this backend's own temp files older than a minute.
 *
 * <p>The directory sync after the rename is best effort and never turns a landed write into an
 * error. On Windows the rename is retried (5 times, 50 ms apart) while an antivirus scanner or an
 * indexer holds the target.
 *
 * <p>Every read-modify-write the activator makes runs under an exclusive lock on a sibling file
 * ({@value #LOCK_NAME}, owner-only, never deleted), so two processes of one application cannot
 * overwrite each other's update. The lock is advisory: it protects against other users of this
 * backend, not against a process that ignores it. On a network file system whose locks are
 * unreliable, run one activator per (account, product) per device.
 *
 * <p><b>Who can reach the files:</b> the files are created owner-only on POSIX, and on Windows
 * they inherit the directory's access control list; there is no owner or mode check on a file
 * that already exists, so keep the directory private to the application's user. Another user who
 * can write the directory can hold the lock (the writers then fail after the wait) or swap a file
 * for a FIFO: Java cannot open a file without blocking, so a FIFO placed at the state path in the
 * instant between the check and the open can stall the read. The sealed record itself stays
 * authenticated whatever the directory holds.
 *
 * <p><b>Android and iOS:</b> there is no default directory. Pass one, for example {@code
 * Context.getNoBackupFilesDir()}, so the record is not backed up and restored onto another device.
 */
public final class FileStateBackend implements StateBackend {

  /** One name per SDK ({@code offline-state-<sdk>-v1.bin}), so two SDKs never share a file. */
  static final String FILE_NAME = "offline-state-java-v1.bin";
  static final String LOCK_NAME = "offline-state-v1.lock";
  static final String TEMP_PREFIX = "." + FILE_NAME + ".";
  static final String IDENTITY_FILE_NAME = "installation-identity-java-v1.bin";
  static final String IDENTITY_LOCK_NAME = "installation-identity.lock";
  /** A heartbeat holds the identity lock across its request, retries included. */
  static final long IDENTITY_LOCK_WAIT_MILLIS = 120_000L;
  static final String TEMP_SUFFIX = ".tmp";
  /** A real record is a few kilobytes (it holds one bundle); this is generous. */
  static final int MAX_STATE_BYTES = 2 * 1024 * 1024;
  static final long STALE_TEMP_AGE_MILLIS = 60_000L;
  static final int RENAME_ATTEMPTS = 5;
  static final long RENAME_RETRY_DELAY_MILLIS = 50L;

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final boolean POSIX =
      java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
  private static final FileAttribute<?>[] FILE_ATTRIBUTES = POSIX
      ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(
          PosixFilePermissions.fromString("rw-------"))}
      : new FileAttribute<?>[0];
  private static final FileAttribute<?>[] DIRECTORY_ATTRIBUTES = POSIX
      ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(
          PosixFilePermissions.fromString("rwx------"))}
      : new FileAttribute<?>[0];

  /**
   * One in-JVM lock per state directory (keyed by its real path): a {@link FileLock} is per JVM
   * and refuses a second taker. An entry is never removed, so the map holds one small lock per
   * directory this process ever used; that is bounded by the (account, product) pairs of one
   * application and is deliberately not reclaimed, which would race with a thread still waiting.
   */
  private static final ConcurrentMap<Path, ReentrantLock> JVM_LOCKS = new ConcurrentHashMap<>();

  /** The longest a writer waits for the state lock before failing with a backend error. */
  static final long LOCK_WAIT_MILLIS = 10_000L;
  static final long LOCK_POLL_MILLIS = 25L;

  /** One non-blocking attempt at the lock: the lock, or {@code null} while another holds it. */
  interface LockAttempt {
    FileLock tryOnce(FileChannel channel) throws IOException;
  }

  /** Opens the state file for reading; a seam so a test can make a regular file fail to open. */
  interface StateOpener {
    SeekableByteChannel open(Path path) throws IOException;
  }

  private static final StateOpener NO_FOLLOW_OPENER = path -> Files.newByteChannel(path,
      StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);

  private final StateOpener opener;
  private final Path directory;
  private final String lockName;
  private final String tempPrefix;
  private final Path path;
  private final Path lockPath;
  private final long lockWaitNanos;
  private final long lockPollMillis;
  private final LockAttempt lockAttempt;

  private FileStateBackend(Path directory, long lockWaitMillis, long lockPollMillis,
      LockAttempt lockAttempt, StateOpener opener) {
    this(directory, FILE_NAME, LOCK_NAME, lockWaitMillis, lockPollMillis, lockAttempt, opener);
  }

  @SuppressWarnings("checkstyle:ParameterNumber")
  private FileStateBackend(Path directory, String fileName, String lockName, long lockWaitMillis,
      long lockPollMillis, LockAttempt lockAttempt, StateOpener opener) {
    this.lockName = lockName;
    this.tempPrefix = "." + fileName + ".";
    this.opener = opener;
    this.directory = directory.toAbsolutePath();
    this.path = this.directory.resolve(fileName);
    this.lockPath = this.directory.resolve(lockName);
    this.lockWaitNanos = TimeUnit.MILLISECONDS.toNanos(lockWaitMillis);
    this.lockPollMillis = lockPollMillis;
    this.lockAttempt = lockAttempt;
  }

  static FileStateBackend withLockSettings(Path directory, long lockWaitMillis,
      long lockPollMillis, LockAttempt lockAttempt) {
    return new FileStateBackend(directory, lockWaitMillis, lockPollMillis, lockAttempt,
        NO_FOLLOW_OPENER);
  }

  static FileStateBackend withOpener(Path directory, StateOpener opener) {
    return new FileStateBackend(directory, LOCK_WAIT_MILLIS, LOCK_POLL_MILLIS,
        FileChannel::tryLock, opener);
  }

  /**
   * A backend keeping its file in {@code directory} (created on the first write). The directory is
   * made absolute now, so a later change of the working directory cannot move the state.
   */
  public static FileStateBackend inDirectory(Path directory) {
    return new FileStateBackend(directory, LOCK_WAIT_MILLIS, LOCK_POLL_MILLIS,
        FileChannel::tryLock, NO_FOLLOW_OPENER);
  }

  /**
   * A backend for an {@code InstallationIdentity} in {@code directory}, typically on the
   * application's persistent volume. It has its own file and lock, so it can share a directory
   * with the offline activator's backend without either overwriting the other.
   */
  public static FileStateBackend forInstallationIdentity(Path directory) {
    return new FileStateBackend(directory, IDENTITY_FILE_NAME, IDENTITY_LOCK_NAME,
        IDENTITY_LOCK_WAIT_MILLIS, LOCK_POLL_MILLIS, FileChannel::tryLock, NO_FOLLOW_OPENER);
  }

  /**
   * The platform's default directory for (account, product): Linux {@code
   * $XDG_DATA_HOME/tamga/<account>/<product>/} (fallback {@code ~/.local/share/...}), macOS {@code
   * ~/Library/Application Support/tamga/...}, Windows {@code %LOCALAPPDATA%\tamga\...}.
   *
   * @return the directory, or empty on Android (the application must pass one) and when the
   *     environment names no home directory.
   * @throws IllegalArgumentException when an id is not a lower-case UUID: the ids become path
   *     segments, so anything else could climb out of the directory.
   */
  public static Optional<Path> defaultDirectory(String accountId, String productId) {
    return defaultDirectory(accountId, productId, System::getenv,
        System.getProperty("os.name", ""), System.getProperty("user.home", ""), isAndroid());
  }

  static Optional<Path> defaultDirectory(String accountId, String productId,
      Function<String, String> environment, String osName, String userHome, boolean android) {
    if (!Ids.isCanonical(accountId)) {
      throw new IllegalArgumentException("accountId must be a lower-case UUID");
    }
    if (!Ids.isCanonical(productId)) {
      throw new IllegalArgumentException("productId must be a lower-case UUID");
    }
    if (android) {
      return Optional.empty();
    }
    String lowerOs = osName.toLowerCase(Locale.ROOT);
    Path base = null;
    if (lowerOs.startsWith("windows")) {
      String localAppData = nonEmpty(environment.apply("LOCALAPPDATA"));
      base = localAppData == null ? null : Paths.get(localAppData);
    } else if (lowerOs.startsWith("mac") || lowerOs.contains("darwin")) {
      String home = nonEmpty(environment.apply("HOME"));
      home = home != null ? home : nonEmpty(userHome);
      base = home == null ? null : Paths.get(home, "Library", "Application Support");
    } else {
      String xdg = nonEmpty(environment.apply("XDG_DATA_HOME"));
      if (xdg != null && Paths.get(xdg).isAbsolute()) {
        base = Paths.get(xdg);
      } else {
        String home = nonEmpty(environment.apply("HOME"));
        home = home != null ? home : nonEmpty(userHome);
        base = home == null ? null : Paths.get(home, ".local", "share");
      }
    }
    return Optional.ofNullable(base).map(dir -> dir.resolve("tamga").resolve(accountId)
        .resolve(productId));
  }

  /** {@link #inDirectory} of {@link #defaultDirectory}, or empty when there is no default. */
  public static Optional<FileStateBackend> withDefaultDirectory(String accountId,
      String productId) {
    return defaultDirectory(accountId, productId).map(FileStateBackend::inDirectory);
  }

  private static boolean isAndroid() {
    return isAndroid(System.getProperty("java.vendor"),
        System.getProperty("java.runtime.name", ""));
  }

  static boolean isAndroid(String vendor, String runtimeName) {
    return "The Android Project".equals(vendor) || runtimeName.contains("Android");
  }

  private static String nonEmpty(String value) {
    return value == null || value.isEmpty() ? null : value;
  }

  /** The file this backend reads and writes. */
  public Path path() {
    return path;
  }

  /**
   * Reads the file without following a symbolic link. A path that is a symbolic link, a
   * directory, a FIFO or any other non-regular entry is refused before it is opened (so a FIFO
   * cannot block the read, which Java cannot open non-blocking), the file is opened with
   * no-follow semantics, and the size cap is enforced on the opened handle: its size and the
   * capped read. Those cases and a file over 2 MiB are {@link CorruptStateException}s.
   *
   * <p>The earlier inspection is never compared with the handle: a file a concurrent {@link
   * #store} legitimately replaced by rename between the two is a different file, not a tampered
   * one, and the handle reads whichever file it opened, whole.
   */
  @Override
  public byte[] load() throws IOException {
    BasicFileAttributes inspected = attributesOrNull();
    if (inspected != null && !inspected.isRegularFile()) {
      throw new CorruptStateException(path + ": " + describe(inspected));
    }
    try (SeekableByteChannel channel = opener.open(path)) {
      if (channel.size() > MAX_STATE_BYTES) {
        throw new CorruptStateException(path + ": the state file is larger than 2 MiB");
      }
      return readCapped(channel);
    } catch (NoSuchFileException e) {
      return null;
    } catch (CorruptStateException e) {
      throw e;
    } catch (IOException e) {
      // O_NOFOLLOW reports a link swapped in after the inspection as an I/O error, and reading a
      // directory swapped in fails: classify by what is at the path now. Only an entry confirmed
      // not to be a regular file is corrupt state; a regular file that fails to open (a flaky
      // network mount) is a backend error, since "corrupt" invites the recovery that overwrites
      // the installed bundle and the receipts.
      BasicFileAttributes now = attributesOrNull();
      if (now != null && !now.isRegularFile()) {
        throw new CorruptStateException(path + ": " + describe(now));
      }
      throw e;
    }
  }

  private BasicFileAttributes attributesOrNull() {
    try {
      return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    } catch (IOException e) {
      return null;
    }
  }

  /** Reads to the end of the file, never past the cap; sized from the file, not from the cap. */
  byte[] readCapped(SeekableByteChannel channel) throws IOException {
    int capacity = (int) Math.min(channel.size(), MAX_STATE_BYTES) + 1;
    ByteBuffer buffer = ByteBuffer.allocate(capacity);
    while (true) {
      if (!buffer.hasRemaining()) {
        if (buffer.capacity() > MAX_STATE_BYTES) {
          break;
        }
        // Grew since it was measured (a writer appending in place): make room and go on.
        ByteBuffer larger = ByteBuffer.allocate(
            (int) Math.min(2L * buffer.capacity(), MAX_STATE_BYTES + 1L));
        buffer.flip();
        larger.put(buffer);
        buffer = larger;
      }
      if (channel.read(buffer) < 0) {
        break;
      }
    }
    if (buffer.position() > MAX_STATE_BYTES) {
      throw new CorruptStateException(path + ": the state file is larger than 2 MiB");
    }
    return Arrays.copyOf(buffer.array(), buffer.position());
  }

  /**
   * Succeeds once the rename landed: the directory sync after it is best effort. A symbolic link
   * at the path is replaced as a link, never followed, which is how a state recovery gets rid of
   * one; a directory or any other non-regular entry is neither replaced nor deleted, and the
   * failure names the path.
   */
  @Override
  public void store(byte[] sealedRecord) throws IOException {
    requireReplaceable();
    Files.createDirectories(directory, DIRECTORY_ATTRIBUTES);
    sweepStaleTempFiles(directory, tempPrefix, System.currentTimeMillis());
    byte[] suffix = new byte[8];
    RANDOM.nextBytes(suffix);
    Path temp = directory.resolve(tempPrefix + RequestEncoder.hex(suffix) + TEMP_SUFFIX);
    try {
      writeSynced(temp, sealedRecord);
      retryTransient(RENAME_ATTEMPTS, RENAME_RETRY_DELAY_MILLIS,
          FileStateBackend::isTransientRenameFailure, () -> {
            requireReplaceable();
            Files.move(temp, path, StandardCopyOption.ATOMIC_MOVE);
            return null;
          });
    } catch (IOException | RuntimeException e) {
      deleteQuietly(temp);
      throw e;
    }
    syncDirectory(directory);
  }

  /** A directory or other non-regular entry at the state path is never replaced or deleted. */
  private void requireReplaceable() throws IOException {
    BasicFileAttributes existing = attributesOrNull();
    if (existing != null && !existing.isRegularFile() && !existing.isSymbolicLink()) {
      throw new IOException(path + ": " + describe(existing)
          + "; the SDK never deletes it, remove it by hand and retry");
    }
  }

  /**
   * Holds an in-process lock and an exclusive OS lock on a sibling lock file for the whole of
   * {@code action}, so two writers, in this process or in others, serialise their
   * read-modify-write. The lock lives on an open handle, so it dies with the process and nothing
   * is ever stale; the lock file is created owner-only, never followed through a link and never
   * deleted. Waiting is bounded by one monotonic deadline: past it, and wherever the filesystem
   * cannot lock at all, the call fails with an {@link IOException} instead of running unlocked.
   *
   * <p>Not re-entrant: the activator never nests it, so a thread that calls it again from inside
   * {@code action} (through this or another backend over the same directory) is a bug, and gets
   * an {@link IllegalStateException} instead of a silent pass-through.
   */
  @Override
  public <T> T exclusive(Critical<T> action) throws IOException {
    final long deadline = System.nanoTime() + lockWaitNanos;
    ReentrantLock jvmLock = JVM_LOCKS.computeIfAbsent(lockKey(), key -> new ReentrantLock());
    if (jvmLock.isHeldByCurrentThread()) {
      throw new IllegalStateException(
          "The offline state lock was entered again by the thread that already holds it");
    }
    if (!acquireJvmLock(jvmLock, deadline)) {
      throw lockTimeout();
    }
    try {
      Files.createDirectories(directory, DIRECTORY_ATTRIBUTES);
      BasicFileAttributes before = requireRegularOrAbsent(lockPath);
      // Read and write, so that a FIFO swapped in after the check above opens without waiting
      // for a peer (on Linux) and is caught by the re-check, instead of hanging this thread.
      try (FileChannel channel = FileChannel.open(lockPath,
          new HashSet<OpenOption>(Arrays.asList(StandardOpenOption.CREATE,
              StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)),
          FILE_ATTRIBUTES)) {
        requireStillRegular(lockPath, before);
        try (FileLock fileLock = lockUntil(channel, deadline)) {
          return action.run();
        }
      }
    } finally {
      jvmLock.unlock();
    }
  }

  /**
   * The in-JVM lock's key: the lock file's path with the directory resolved through every link
   * (as far as it exists), so two spellings of one directory share one lock instead of one
   * blocking the other as a foreign holder.
   */
  private Path lockKey() throws IOException {
    Path existing = directory;
    while (!Files.exists(existing)) {
      // The root exists, so an absolute path always ends the loop before it runs out of parents.
      existing = java.util.Objects.requireNonNull(existing.getParent());
    }
    return existing.toRealPath().resolve(existing.relativize(directory)).resolve(lockName);
  }

  private boolean acquireJvmLock(ReentrantLock jvmLock, long deadline) throws IOException {
    try {
      long remaining = deadline - System.nanoTime();
      return jvmLock.tryLock(Math.max(0L, remaining), TimeUnit.NANOSECONDS);
    } catch (InterruptedException e) {
      throw interrupted(e);
    }
  }

  private FileLock lockUntil(FileChannel channel, long deadline) throws IOException {
    while (true) {
      FileLock lock;
      try {
        lock = lockAttempt.tryOnce(channel);
      } catch (OverlappingFileLockException e) {
        // Another channel of this JVM holds it: just as busy as a lock held by another process.
        lock = null;
      } catch (ClosedByInterruptException e) {
        throw interrupted(e);
      } catch (IOException e) {
        throw new IOException("This filesystem cannot lock " + lockPath
            + "; refusing to touch the offline state unlocked.", e);
      }
      if (lock != null) {
        return lock;
      }
      if (deadline - System.nanoTime() <= 0) {
        throw lockTimeout();
      }
      try {
        Thread.sleep(lockPollMillis);
      } catch (InterruptedException e) {
        throw interrupted(e);
      }
    }
  }

  private IOException lockTimeout() {
    return new IOException("Timed out waiting for the offline state lock " + lockPath
        + "; another process or thread holds it.");
  }

  private InterruptedIOException interrupted(Exception cause) {
    Thread.currentThread().interrupt();
    InterruptedIOException failure = new InterruptedIOException(
        "Interrupted while waiting for the offline state lock " + lockPath);
    failure.initCause(cause);
    return failure;
  }

  /**
   * The lock file must be a regular file; a link or a directory there is never followed.
   *
   * @return its attributes, or {@code null} when it does not exist yet
   */
  private static BasicFileAttributes requireRegularOrAbsent(Path lock) throws IOException {
    BasicFileAttributes attributes;
    try {
      attributes = Files.readAttributes(lock, BasicFileAttributes.class,
          LinkOption.NOFOLLOW_LINKS);
    } catch (NoSuchFileException e) {
      return null;
    }
    if (!attributes.isRegularFile()) {
      throw new IOException("The offline state lock path is not a regular file: " + lock);
    }
    return attributes;
  }

  /** After the open: still a regular file, the very one inspected before when that is known. */
  static void requireStillRegular(Path lock, BasicFileAttributes before)
      throws IOException {
    BasicFileAttributes now = requireRegularOrAbsent(lock);
    boolean swapped = now == null || (before != null && before.fileKey() != null
        && !before.fileKey().equals(now.fileKey()));
    if (swapped) {
      throw new IOException("The offline state lock path changed while it was opened: " + lock);
    }
  }

  private static void writeSynced(Path temp, byte[] bytes) throws IOException {
    try (FileChannel channel = FileChannel.open(temp,
        EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
        FILE_ATTRIBUTES)) {
      ByteBuffer buffer = ByteBuffer.wrap(bytes);
      while (buffer.hasRemaining()) {
        channel.write(buffer);
      }
      channel.force(true);
    }
  }

  /**
   * Removes this backend's temp files a crashed write left behind. Only files at least a minute
   * old go, so a write another process of the same application is making right now is never
   * pulled from under it. Best effort.
   */
  static void sweepStaleTempFiles(Path directory, long nowMillis) {
    sweepStaleTempFiles(directory, TEMP_PREFIX, nowMillis);
  }

  private static void sweepStaleTempFiles(Path directory, String tempPrefix, long nowMillis) {
    try (DirectoryStream<Path> entries = Files.newDirectoryStream(directory)) {
      for (Path entry : entries) {
        String name = String.valueOf(entry.getFileName());
        if (!name.startsWith(tempPrefix) || !name.endsWith(TEMP_SUFFIX)) {
          continue;
        }
        BasicFileAttributes attributes = Files.readAttributes(entry, BasicFileAttributes.class,
            LinkOption.NOFOLLOW_LINKS);
        if (attributes.isRegularFile()
            && nowMillis - attributes.lastModifiedTime().toMillis() >= STALE_TEMP_AGE_MILLIS) {
          deleteQuietly(entry);
        }
      }
    } catch (IOException | RuntimeException e) {
      // Best effort: a sweep that cannot run never stops a write.
      return;
    }
  }

  /** An operation that may fail with an IOException. */
  interface IoOperation<T> {
    T run() throws IOException;
  }

  /**
   * Runs {@code operation}, retrying up to {@code attempts} times in total while it fails with an
   * error {@code isTransient} accepts.
   */
  static <T> T retryTransient(int attempts, long delayMillis, Predicate<IOException> isTransient,
      IoOperation<T> operation) throws IOException {
    int attempt = 1;
    while (true) {
      try {
        return operation.run();
      } catch (IOException e) {
        if (attempt >= attempts || !isTransient.test(e)) {
          throw e;
        }
        attempt++;
        try {
          Thread.sleep(delayMillis);
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
          throw e;
        }
      }
    }
  }

  /**
   * On Windows a rename onto a file an antivirus scanner or an indexer has open fails for a moment
   * with access denied or a sharing violation, whose message is in the system language, so any
   * file-system failure there is retried (bounded) except a vanished temp file. Nowhere else is a
   * rename failure transient.
   */
  static boolean isTransientRenameFailure(IOException failure) {
    return isTransientRenameFailure(System.getProperty("os.name", ""), failure);
  }

  static boolean isTransientRenameFailure(String osName, IOException failure) {
    if (!osName.toLowerCase(Locale.ROOT).startsWith("windows")) {
      return false;
    }
    return failure instanceof FileSystemException && !(failure instanceof NoSuchFileException);
  }

  private static void syncDirectory(Path directory) {
    try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
      channel.force(true);
    } catch (IOException | RuntimeException e) {
      // Best effort by contract: this only makes the rename durable, never atomic, and a platform
      // that cannot open a directory (Windows) has nothing to sync.
      return;
    }
  }

  private static void deleteQuietly(Path file) {
    try {
      Files.deleteIfExists(file);
    } catch (IOException | RuntimeException e) {
      // Best effort: the error worth reporting is the one that made the cleanup necessary.
      return;
    }
  }

  private static String describe(BasicFileAttributes attributes) {
    if (attributes.isSymbolicLink()) {
      return "the state path is a symbolic link";
    }
    if (attributes.isDirectory()) {
      return "the state path is a directory";
    }
    return "the state path is not a regular file";
  }
}
