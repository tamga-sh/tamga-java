package sh.tamga.sdk.offline;

import java.io.IOException;

/**
 * Where the sealed offline state record lives. The record is opaque bytes: a backend never sees
 * plaintext and needs no knowledge of the format.
 *
 * <p>Implement it to keep the record in an OS keychain or a secrets store; a keychain also narrows
 * the "restored an older copy of the state file" residual risk of the file backend. {@link
 * #store} must be atomic: after a crash {@link #load} returns the old record or the new one, never
 * a mixture.
 *
 * <p>{@link #load} may run while another thread or process is inside {@link #store} (a read
 * outside {@link #exclusive} never waits for a writer), so it must return a whole record, the old
 * one or the new one. Writes are made inside {@link #exclusive}.
 */
public interface StateBackend {

  /**
   * The stored record, or {@code null} when nothing was stored yet.
   *
   * @throws CorruptStateException when something is stored that cannot be a record (far too large,
   *     not a regular file, a symbolic link): reported as {@code STATE_TAMPERED}, which an
   *     activation request recovers from.
   * @throws IOException on any other failure to read: reported as a backend failure.
   */
  byte[] load() throws IOException;

  /**
   * Replaces the stored record.
   *
   * @throws IOException when the record could not be stored.
   */
  void store(byte[] sealedRecord) throws IOException;

  /** A piece of work to run under {@link #exclusive}. */
  interface Critical<T> {
    /** Runs the work. */
    T run();
  }

  /**
   * Runs {@code action} holding an exclusive lock on this backend's state, shared with every other
   * user of the same state, in this process and in others. The activator runs every
   * read-modify-write of the record inside it, so two writers cannot overwrite each other's
   * update. The activator never calls {@code exclusive} again from inside an action, so the lock
   * need not be re-entrant.
   *
   * <p>The default runs the action without a lock: right for a backend whose own storage
   * serialises writers, wrong for one shared between processes without any locking.
   *
   * @throws IOException when the lock could not be taken
   */
  default <T> T exclusive(Critical<T> action) throws IOException {
    return action.run();
  }

  /** Something is stored that cannot be a state record. */
  class CorruptStateException extends IOException {
    private static final long serialVersionUID = 1L;

    /** Creates the exception; the message may name a path but never a value. */
    public CorruptStateException(String message) {
      super(message);
    }
  }
}
