package sh.tamga.sdk.support;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.Base64;

/** Typed access to the server-produced {@code ml_dsa_vectors.json}. */
public final class MlDsaVectors {

  private static final JsonNode ROOT = Vectors.load("ml_dsa_vectors.json");

  private MlDsaVectors() {
  }

  /** The whole document, for tests that walk a section. */
  public static JsonNode root() {
    return ROOT;
  }

  /** The shared test key, as SPKI DER. */
  public static byte[] publicKey() {
    return Base64.getDecoder().decode(publicKeyBase64());
  }

  /** The shared test key as the server publishes it. */
  public static String publicKeyBase64() {
    return ROOT.path("key").path("public_key_spki_b64").asText();
  }

  /** A second, unrelated ML-DSA-87 key. */
  public static String otherPublicKeyBase64() {
    return ROOT.path("other_public_key_spki_b64").asText();
  }

  /** The shared key's {@code kid}. */
  public static String keyId() {
    return ROOT.path("key").path("kid").asText();
  }

  /** The context string the vectors name for {@code format}, e.g. {@code license_file}. */
  public static String context(String format) {
    return ROOT.path("contexts").path(format).asText();
  }

  /** The signed payload of the plain licence-file vector. */
  public static String plainLicencePayload() {
    return ROOT.path("licence_file").path("plain").path("payload_json").asText();
  }

  /** The PEM of the plain licence-file vector. */
  public static String plainLicencePem() {
    return ROOT.path("licence_file").path("plain").path("certificate").asText();
  }

  /** The PEM of the encrypted licence-file vector. */
  public static String encryptedLicencePem() {
    return ROOT.path("licence_file").path("encrypted").path("certificate").asText();
  }

  /** The licence key the encrypted licence-file vector was sealed with. */
  public static String encryptedLicenceKey() {
    return ROOT.path("licence_file").path("encrypted").path("license_key").asText();
  }

  /** The signed payload of the encrypted licence-file vector, after decryption. */
  public static String encryptedLicencePayload() {
    return ROOT.path("licence_file").path("encrypted").path("payload_json").asText();
  }

  /** The PEM of the machine-file vector. */
  public static String machinePem() {
    return ROOT.path("machine_file").path("certificate").asText();
  }

  /** The signed payload of the machine-file vector. */
  public static String machinePayload() {
    return ROOT.path("machine_file").path("payload_json").asText();
  }

  /** A {@code wrong_context} certificate by name. */
  public static String wrongContext(String name) {
    return ROOT.path("wrong_context").path(name).asText();
  }
}
