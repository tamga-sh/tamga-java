package sh.tamga.sdk.offline;

import java.io.IOException;

/** A memory backend that runs one callback when the next exclusive section is entered. */
final class HookBackend implements StateBackend {

  final MemoryStateBackend inner = new MemoryStateBackend();
  Runnable beforeNextExclusive;
  Runnable beforeEveryExclusive;
  private boolean inHook;
  /** How many of the next loads pretend there is no state yet. */
  int emptyLoads;

  @Override
  public byte[] load() {
    if (emptyLoads > 0) {
      emptyLoads--;
      return null;
    }
    return inner.load();
  }

  @Override
  public void store(byte[] sealedRecord) {
    inner.store(sealedRecord);
  }

  @Override
  public <T> T exclusive(Critical<T> action) throws IOException {
    if (!inHook) {
      inHook = true;
      try {
        Runnable hook = beforeNextExclusive;
        beforeNextExclusive = null;
        if (hook != null) {
          hook.run();
        }
        if (beforeEveryExclusive != null) {
          beforeEveryExclusive.run();
        }
      } finally {
        inHook = false;
      }
    }
    return inner.exclusive(action);
  }
}
