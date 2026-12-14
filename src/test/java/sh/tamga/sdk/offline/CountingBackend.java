package sh.tamga.sdk.offline;

import java.io.IOException;

/** A memory backend that counts lock takers and writes, and can refuse the lock. */
final class CountingBackend implements StateBackend {

  final MemoryStateBackend inner = new MemoryStateBackend();
  int exclusives;
  int stores;
  boolean lockBroken;

  @Override
  public byte[] load() {
    return inner.load();
  }

  @Override
  public void store(byte[] sealedRecord) {
    stores++;
    inner.store(sealedRecord);
  }

  @Override
  public <T> T exclusive(Critical<T> action) throws IOException {
    exclusives++;
    if (lockBroken) {
      throw new IOException("cannot lock: read-only file system");
    }
    return inner.exclusive(action);
  }
}
