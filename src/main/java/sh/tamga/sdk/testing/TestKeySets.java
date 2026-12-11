package sh.tamga.sdk.testing;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.model.SigningKey;

/**
 * <b>Test-only.</b> Builds the {@link SigningKeySet} an application's tests verify against, from
 * test keys: one active key and any number of retired ones, the shape the server's signing-keys
 * route returns after a rotation.
 *
 * <p>An active key verifies everything, signed responses included. A retired key still verifies
 * files and proofs issued before the rotation but not a live response, which the server signs with
 * its active key.
 */
public final class TestKeySets {

  private static final ObjectMapper JSON = new ObjectMapper();

  private TestKeySets() {
  }

  /** A key set trusting exactly the public halves of {@code keys}, every one of them active. */
  public static SigningKeySet active(TestSigningKey... keys) {
    List<SigningKey> entries = new ArrayList<>();
    for (TestSigningKey key : keys) {
      entries.add(SigningKey.mlDsa87(key.keyId(), key.publicKeyBase64()));
    }
    return SigningKeySet.of(entries);
  }

  /**
   * A key set after a rotation: {@code current} active and every key in {@code retired} retired.
   */
  public static SigningKeySet withRetired(TestSigningKey current, TestSigningKey... retired) {
    List<SigningKey> entries = new ArrayList<>();
    entries.add(SigningKey.mlDsa87(current.keyId(), current.publicKeyBase64()));
    for (TestSigningKey key : retired) {
      entries.add(retiredKey(key));
    }
    return SigningKeySet.of(entries);
  }

  private static SigningKey retiredKey(TestSigningKey key) {
    ObjectNode attributes = JSON.createObjectNode();
    attributes.put("algorithm", SigningKey.ML_DSA_87_ALGORITHM);
    attributes.put("publicKey", key.publicKeyBase64());
    attributes.put("status", SigningKey.RETIRED_STATUS);
    attributes.put("created", Instant.EPOCH.toString());
    attributes.put("retired", Instant.now().toString());
    ObjectNode resource = JSON.createObjectNode();
    resource.put("id", key.keyId());
    resource.set("attributes", attributes);
    return SigningKey.fromResourceNode(resource);
  }
}
