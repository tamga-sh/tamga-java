package sh.tamga.sdk.offline;

/**
 * Keeps the sealed record in memory: for tests, and for applications that persist the record
 * themselves between runs by reading it back with {@link #snapshot()} and restoring it with {@link
 * #set(byte[])}.
 */
public final class MemoryStateBackend implements StateBackend {

  private byte[] bytes;

  /** An empty backend. */
  public MemoryStateBackend() {
  }

  @Override
  public synchronized byte[] load() {
    return bytes == null ? null : bytes.clone();
  }

  @Override
  public synchronized void store(byte[] sealedRecord) {
    this.bytes = sealedRecord.clone();
  }

  @Override
  public <T> T exclusive(Critical<T> action) {
    synchronized (this) {
      return action.run();
    }
  }

  /** The sealed record as last stored, or {@code null}. */
  public synchronized byte[] snapshot() {
    return load();
  }

  /** Replaces the stored bytes; {@code null} empties the backend. */
  public synchronized void set(byte[] sealedRecord) {
    this.bytes = sealedRecord == null ? null : sealedRecord.clone();
  }
}
