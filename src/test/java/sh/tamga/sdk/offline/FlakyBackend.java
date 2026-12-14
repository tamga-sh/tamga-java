package sh.tamga.sdk.offline;

import java.io.IOException;

/** A backend over memory that counts writes and can be told to fail. */
final class FlakyBackend implements StateBackend {

  final MemoryStateBackend inner = new MemoryStateBackend();
  int stores;
  boolean failLoad;
  boolean failStore;
  boolean corrupt;

  @Override
  public byte[] load() throws IOException {
    if (corrupt) {
      throw new CorruptStateException("not a record");
    }
    if (failLoad) {
      throw new IOException("disk on fire");
    }
    return inner.load();
  }

  @Override
  public void store(byte[] sealedRecord) throws IOException {
    if (failStore) {
      throw new IOException("disk full");
    }
    stores++;
    inner.store(sealedRecord);
  }
}
