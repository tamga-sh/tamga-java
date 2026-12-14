package sh.tamga.sdk.model;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.Instant;
import java.util.Objects;

/**
 * One public signing key an account has held -- the {@code signing-keys} resource served by
 * {@code GET /v1/accounts/{account_id}/signing-keys}, current and retired keys alike.
 *
 * <p>Retired keys are published deliberately, and that is the whole point of the route: an offline
 * {@code .lic} or {@code .machine} file names the key that signed it in its {@code kid} claim, and
 * a client holding a file issued before the account's last rotation needs that key. Its only other
 * options are to fail verification on an authentic file or to accept any key, and the second
 * defeats signing entirely.
 *
 * <p>Two things about this resource are easy to get wrong.
 *
 * <p><b>The resource {@code id} IS the {@code kid}.</b> It is not a UUID like every other resource
 * this SDK decodes: the server sets the id from the same value it writes into the file's claim.
 * So matching a file to its key needs no local hashing at all on this path. {@link
 * sh.tamga.sdk.crypto.MlDsa87#keyId(byte[])} exists for the other direction -- a key pinned in an
 * application binary, with no API call in sight -- and as a cross-check against what the server
 * published.
 *
 * <p><b>{@code publicKey} is camelCase inside an otherwise snake_case attribute bag.</b> The
 * server's {@code SigningKeyAttributes} carries no {@code rename_all}; the single field rename on
 * {@code public_key} is the only exception, and {@code algorithm}, {@code status}, {@code created}
 * and {@code retired} are all bare. Reading {@code public_key} here yields {@code null} and
 * nothing else complains -- the same trap the {@link Release} resource sets from the opposite
 * direction.
 *
 * <p><b>ML-DSA-87 only.</b> Every key the server publishes has {@code algorithm} {@code
 * "ml_dsa_87"}, and {@code publicKey} is standard base64 of a 2614-byte {@code
 * SubjectPublicKeyInfo} DER structure (a fixed 22-byte prefix and the 2592-byte raw key). Rows for
 * any other algorithm are not something this SDK can verify with and are skipped by
 * {@link sh.tamga.sdk.checkout.SigningKeySet#of}.
 *
 * <p>Every account publishes its active key from creation and rotation retires rather than
 * deletes, so the listing is never empty for an account that exists. The route still needs the
 * {@code account.read} permission, which a license-key credential lacks: pin the account's public
 * key with {@link sh.tamga.sdk.checkout.SigningKeySet#ofPublicKeys} in an installed application.
 */
public final class SigningKey {

  /** The {@code algorithm} value the server writes for every key it publishes. */
  public static final String ML_DSA_87_ALGORITHM = "ml_dsa_87";

  /** Wire {@code status} of the key currently signing new files: at most one per algorithm. */
  public static final String ACTIVE_STATUS = "active";

  /** Wire {@code status} of a key kept for verification only. */
  public static final String RETIRED_STATUS = "retired";

  private final String keyId;
  private final String algorithm;
  private final String publicKey;
  private final String status;
  private final Instant created;
  private final Instant retired;

  private SigningKey(String keyId, String algorithm, String publicKey, String status,
      Instant created, Instant retired) {
    this.keyId = keyId;
    this.algorithm = algorithm;
    this.publicKey = publicKey;
    this.status = status;
    this.created = created;
    this.retired = retired;
  }

  /**
   * Decodes a single {@code {id, type, attributes}} signing-key resource node.
   *
   * <p>The {@code id} is read as the {@code kid} -- see the type-level remarks -- and {@code
   * publicKey} is read under exactly that spelling.
   */
  public static SigningKey fromResourceNode(JsonNode resource) {
    if (resource == null || resource.isNull()) {
      return null;
    }
    JsonNode attrs = resource.path("attributes");
    return new SigningKey(
        WireNodes.text(resource, "id"),
        WireNodes.text(attrs, "algorithm"),
        WireNodes.text(attrs, "publicKey"),
        WireNodes.text(attrs, "status"),
        WireNodes.instant(attrs, "created"),
        WireNodes.instant(attrs, "retired"));
  }

  /**
   * Builds an ML-DSA-87 key record from an id and a public key the caller already holds -- a key
   * pinned in the application binary, loaded from a bundled file, or fetched by a build step.
   *
   * <p>That path matters more than it looks: the signing-keys route requires the {@code
   * account.read} permission, which a license-key credential does not hold, so an embedded client
   * cannot fetch the set at all. An offline verifier that only works while it has a network is not
   * offline. {@link sh.tamga.sdk.checkout.SigningKeySet#ofPublicKeys} derives the id for you and
   * is the usual entry point; this one is here for a caller who has both halves already.
   *
   * @param keyId the key's id, as {@link sh.tamga.sdk.crypto.MlDsa87#keyId(byte[])} computes it and
   *     as an offline file's {@code kid} claim names it.
   * @param publicKey the public key exactly as the server publishes it: standard base64 of the
   *     2614-byte SubjectPublicKeyInfo DER.
   */
  public static SigningKey mlDsa87(String keyId, String publicKey) {
    return new SigningKey(keyId, ML_DSA_87_ALGORITHM, publicKey, ACTIVE_STATUS, null, null);
  }

  /**
   * As {@link #mlDsa87}, for a key the account has since rotated out: it still verifies what it
   * signed, but it is not {@linkplain #isLive() live}, so a fresh offline bundle signed with it is
   * refused at import while a bundle installed under it keeps verifying.
   */
  public static SigningKey retiredMlDsa87(String keyId, String publicKey) {
    return new SigningKey(keyId, ML_DSA_87_ALGORITHM, publicKey, RETIRED_STATUS, null, null);
  }

  /**
   * The key's id: the JSON:API resource {@code id}, and the value an offline file's {@code kid}
   * claim names.
   */
  public String keyId() {
    return keyId;
  }

  /** The signing algorithm -- {@code "ml_dsa_87"} on every row the server publishes. */
  public String algorithm() {
    return algorithm;
  }

  /** The public half, standard base64 of the SubjectPublicKeyInfo DER, exactly as published. */
  public String publicKey() {
    return publicKey;
  }

  /** {@code "active"} or {@code "retired"}, or {@code null} when the server sent neither. */
  public String status() {
    return status;
  }

  /** When the key was created, or {@code null}. */
  public Instant created() {
    return created;
  }

  /**
   * When the key was retired, or {@code null} while it is still active.
   *
   * <p>Absent rather than null on the wire for an active key -- the server skips the field
   * entirely ({@code skip_serializing_if = "Option::is_none"}), so the two are indistinguishable
   * here and both read as {@code null}.
   */
  public Instant retired() {
    return retired;
  }

  /**
   * Whether this key is retired: verification only, no longer signing.
   *
   * <p>A file that verifies only under a retired key is authentic and was issued before the
   * account's last rotation. Nothing is wrong with it, but whatever hands these out is due a fresh
   * checkout.
   */
  public boolean isRetired() {
    return RETIRED_STATUS.equals(status);
  }

  /**
   * Whether this key may sign a live response: its {@code status} is exactly {@code "active"} and
   * it carries no {@code retired} time. An allowlist, not the negation of {@link #isRetired()}: a
   * missing, unknown or differently cased status is not live, so a status the server adds later
   * never quietly counts as active. A key built with {@link #mlDsa87} (a pinned key) is live.
   *
   * <p>Only signed validation responses need a live key; files and proofs verify under every key
   * in the set, retired ones included.
   *
   * @return {@code true} only for an active, unretired key
   */
  public boolean isLive() {
    return ACTIVE_STATUS.equals(status) && retired == null;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof SigningKey)) {
      return false;
    }
    SigningKey that = (SigningKey) other;
    return Objects.equals(keyId, that.keyId) && Objects.equals(publicKey, that.publicKey)
        && Objects.equals(algorithm, that.algorithm) && Objects.equals(status, that.status);
  }

  @Override
  public int hashCode() {
    return Objects.hash(keyId, publicKey, algorithm, status);
  }
}
