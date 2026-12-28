package sh.tamga.sdk;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The sequence a machine presents with each heartbeat. The server advances it on every ping, so two
 * copies of one installation fall out of step and are noticed.
 *
 * <p>The latest value is stored with the {@link InstallationIdentity} before the ping returns. The
 * boot nonce sent with it is random per process and is never stored. A ping holds the store's lock
 * from reading the value to storing the new one, so pings never present the same value by accident,
 * in this process or in another one that shares the store.
 */
public final class HeartbeatSequence {

  private static final SecureRandom RANDOM = new SecureRandom();

  // One per process, not per instance: two values from one process would read as two copies.
  static final String BOOT = newBoot();

  private final InstallationIdentity identity;
  private final ReentrantLock gate = new ReentrantLock();

  HeartbeatSequence(InstallationIdentity identity) {
    this.identity = identity;
  }

  private static String newBoot() {
    byte[] bytes = new byte[18];
    RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  ReentrantLock gate() {
    return gate;
  }

  InstallationIdentity identity() {
    return identity;
  }
}
