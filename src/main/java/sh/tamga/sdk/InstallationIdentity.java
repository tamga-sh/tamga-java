package sh.tamga.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import okio.ByteString;
import sh.tamga.sdk.error.TamgaInstallationIdentityException;
import sh.tamga.sdk.model.TamgaJsonMapper;
import sh.tamga.sdk.offline.StateBackend;

/**
 * An identity that belongs to this installation's data rather than to its hardware, for containers,
 * virtual machines and other places where no hardware identifier is stable.
 *
 * <p>A random installation id is generated once and kept in the storage you supply, together with
 * the latest heartbeat sequence, so a copy of the application's data carries both (which is how the
 * server can notice a clone). Activate with
 * {@code CreateMachineOptions.ofInstallation(...)} and ping with {@link #heartbeatSequence()}.
 *
 * <p>One record keeps a sequence per machine (the 16 most recently pinged). Create <b>one identity
 * object per process</b>. Several processes may share an identity only through shared storage whose
 * {@link StateBackend#exclusive} really excludes the others: each ping holds it from reading the
 * sequence to storing the new one. Copies of the record are what the server detects.
 *
 * <p>The storage is the offline activator's {@link StateBackend} interface, but it must be a
 * <b>separate store</b> from the activator's: each keeps one record of its own format. For a file,
 * use {@code FileStateBackend.forInstallationIdentity(directory)}. Whoever can copy the record can
 * copy the identity.
 */
public final class InstallationIdentity {

  private static final int MAX_RECORD_BYTES = 8192;
  private static final int MAX_MACHINES = 16;
  private static final Pattern UUID_TEXT = Pattern.compile(
      "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
  private static final SecureRandom RANDOM = new SecureRandom();

  private final StateBackend storage;
  private final String installationId;
  private final String fingerprint;
  private final HeartbeatSequence heartbeatSequence;

  private InstallationIdentity(StateBackend storage, String installationId) {
    this.storage = storage;
    this.installationId = installationId;
    this.fingerprint = fingerprintOf(installationId);
    this.heartbeatSequence = new HeartbeatSequence(this);
  }

  /**
   * Loads the stored identity, or generates and stores a new one.
   *
   * @param storage where the identity record is kept
   * @throws TamgaInstallationIdentityException when the storage fails, or holds something that is
   *     not an identity record; that is never overwritten, because a silently regenerated id would
   *     be a new machine on the license
   */
  public static InstallationIdentity loadOrCreate(StateBackend storage) {
    if (storage == null) {
      throw new NullPointerException("storage");
    }
    String id = exclusive(storage, () -> {
      byte[] blob = load(storage);
      if (blob != null) {
        return parse(blob).installationId;
      }
      String created = newInstallationId();
      store(storage, new Stored(created, new LinkedHashMap<>()));
      return created;
    });
    return new InstallationIdentity(storage, id);
  }

  /** Lower-case hex of {@code SHA-256("tamga-install-v1:" + installationId)}. */
  public static String fingerprintOf(String installationId) {
    if (installationId == null || installationId.isEmpty()) {
      throw new IllegalArgumentException("installationId is required.");
    }
    try {
      MessageDigest sha = MessageDigest.getInstance("SHA-256");
      return ByteString.of(sha.digest(
          ("tamga-install-v1:" + installationId).getBytes(StandardCharsets.US_ASCII))).hex();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is not available", e);
    }
  }

  /** The installation id: a lower-case version 4 UUID string. */
  public String installationId() {
    return installationId;
  }

  /** The machine fingerprint derived from {@link #installationId()}. */
  public String fingerprint() {
    return fingerprint;
  }

  /** The heartbeat sequence kept with this identity. */
  public HeartbeatSequence heartbeatSequence() {
    return heartbeatSequence;
  }

  /** Runs {@code body} holding the store's lock. */
  <T> T locked(Supplier<T> body) {
    return exclusive(storage, body);
  }

  /** The stored sequence for {@code machineId}, or {@code null}. Call inside {@link #locked}. */
  String sequenceFor(String machineId) {
    return read().sequences.get(machineId);
  }

  /** Stores a machine's sequence. Call inside {@link #locked}. */
  void saveSequence(String machineId, String sequence) {
    Map<String, String> sequences = read().sequences;
    // Re-inserted at the end, so the entry dropped at the cap is the least recently pinged one.
    sequences.remove(machineId);
    sequences.put(machineId, sequence);
    if (sequences.size() > MAX_MACHINES) {
      sequences.remove(sequences.keySet().iterator().next());
    }
    try {
      store(storage, new Stored(installationId, sequences));
    } catch (UncheckedIOException e) {
      throw new TamgaInstallationIdentityException(
          "The installation identity storage failed.", e.getCause());
    }
  }

  private Stored read() {
    byte[] blob;
    try {
      blob = load(storage);
    } catch (UncheckedIOException e) {
      throw new TamgaInstallationIdentityException(
          "The installation identity storage failed.", e.getCause());
    }
    if (blob == null) {
      throw new TamgaInstallationIdentityException("The stored installation identity is gone.");
    }
    Stored stored = parse(blob);
    if (!installationId.equals(stored.installationId)) {
      throw new TamgaInstallationIdentityException(
          "The stored installation identity was replaced.");
    }
    return stored;
  }

  private static <T> T exclusive(StateBackend storage, Supplier<T> body) {
    try {
      return storage.exclusive(body::get);
    } catch (IOException | UncheckedIOException e) {
      throw new TamgaInstallationIdentityException(
          "The installation identity storage failed.", e);
    }
  }

  private static byte[] load(StateBackend storage) {
    try {
      return storage.load();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static void store(StateBackend storage, Stored stored) {
    Map<String, Object> record = new LinkedHashMap<>();
    record.put("v", 1);
    record.put("installation_id", stored.installationId);
    if (!stored.sequences.isEmpty()) {
      record.put("machines", stored.sequences);
    }
    try {
      storage.store(TamgaJsonMapper.instance().writeValueAsBytes(record));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static Stored parse(byte[] blob) {
    String damaged = "The stored record is not an installation identity.";
    if (blob.length == 0 || blob.length > MAX_RECORD_BYTES) {
      throw new TamgaInstallationIdentityException(damaged);
    }
    try {
      JsonNode root = TamgaJsonMapper.instance().readTree(blob);
      JsonNode id = root.path("installation_id");
      if (root.path("v").asInt() != 1 || !id.isTextual()
          || !UUID_TEXT.matcher(id.asText()).matches()) {
        throw new TamgaInstallationIdentityException(damaged);
      }
      Map<String, String> sequences = new LinkedHashMap<>();
      // The single-pair form written before the record kept one sequence per machine.
      if (root.hasNonNull("machine_id") && root.hasNonNull("sequence")) {
        sequences.put(root.get("machine_id").asText(), root.get("sequence").asText());
      }
      root.path("machines").fields()
          .forEachRemaining(entry -> sequences.put(entry.getKey(), entry.getValue().asText()));
      return new Stored(id.asText(), sequences);
    } catch (IOException e) {
      throw new TamgaInstallationIdentityException(damaged, e);
    }
  }

  private static String newInstallationId() {
    byte[] bytes = new byte[16];
    RANDOM.nextBytes(bytes);
    bytes[6] = (byte) ((bytes[6] & 0x0f) | 0x40);
    bytes[8] = (byte) ((bytes[8] & 0x3f) | 0x80);
    java.nio.ByteBuffer buffer = java.nio.ByteBuffer.wrap(bytes);
    return new UUID(buffer.getLong(), buffer.getLong()).toString();
  }

  private static final class Stored {
    private final String installationId;
    private final Map<String, String> sequences;

    private Stored(String installationId, Map<String, String> sequences) {
      this.installationId = installationId;
      this.sequences = sequences;
    }
  }
}
