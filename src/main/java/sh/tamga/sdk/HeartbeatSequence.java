package sh.tamga.sdk;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The sequence a machine presents with each heartbeat. The server advances it on every ping, so two
 * copies of one installation fall out of step and are noticed.
 *
 * <p>The latest value is stored with the {@link InstallationIdentity} before the ping returns. The
 * boot nonce sent with it is random per process and is never stored. Pings through one instance run
 * one at a time, so two of them never present the same value by accident.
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

  /** The value to present for {@code machineId}: {@code null} before its first ping. */
  String valueFor(String machineId) {
    return identity.sequenceFor(machineId);
  }

  void save(String machineId, String value) {
    identity.saveSequence(machineId, value);
  }
}
