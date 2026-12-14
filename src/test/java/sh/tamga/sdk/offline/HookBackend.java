package sh.tamga.sdk.offline;

import java.io.IOException;

/** A memory backend that runs one callback when the next exclusive section is entered. */
final class HookBackend implements StateBackend {

  final MemoryStateBackend inner = new MemoryStateBackend();
  Runnable beforeNextExclusive;

  @Override
  public byte[] load() {
    return inner.load();
  }

  @Override
  public void store(byte[] sealedRecord) {
    inner.store(sealedRecord);
  }

  @Override
  public <T> T exclusive(Critical<T> action) throws IOException {
    Runnable hook = beforeNextExclusive;
    beforeNextExclusive = null;
    if (hook != null) {
      hook.run();
    }
    return inner.exclusive(action);
  }
}
