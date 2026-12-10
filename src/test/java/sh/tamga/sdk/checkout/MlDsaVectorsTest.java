package sh.tamga.sdk.checkout;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import sh.tamga.sdk.crypto.AesGcm;
import sh.tamga.sdk.crypto.Hkdf;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.LicenseScheme;
import sh.tamga.sdk.model.Machine;
import sh.tamga.sdk.support.CheckoutFixture;
import sh.tamga.sdk.support.MlDsaVectors;

/**
 * The server-produced {@code .lic} and {@code .machine} vectors of {@code ml_dsa_vectors.json},
 * verify-only: ML-DSA signing is randomised, so nothing here compares a signature this SDK
 * produced with a committed one. Includes the {@code wrong_context} set, which every verifier
 * must reject.
 */
class MlDsaVectorsTest {

  private static final ObjectMapper JSON = new ObjectMapper();

  /** A vector file: its PEM and the label used in assertion messages. */
  private static final class Vector {
    final String name;
    final String pem;
    final boolean machine;

    Vector(String name, String pem, boolean machine) {
      this.name = name;
      this.pem = pem;
      this.machine = machine;
    }

    JsonNode certificate() {
      String body = pem.replaceAll("-----(BEGIN|END) (LICENSE|MACHINE) FILE-----", "")
          .replaceAll("\\s", "");
      try {
        return JSON.readTree(Base64.getDecoder().decode(body));
      } catch (IOException e) {
        throw new IllegalStateException(e);
      }
    }

    byte[] message() {
      return certificate().get("enc").asText().getBytes(StandardCharsets.UTF_8);
    }

    byte[] signature() {
      return Base64.getDecoder().decode(certificate().get("sig").asText());
    }

    MlDsa87.Context context() {
      return machine ? MlDsa87.Context.MACHINE_FILE : MlDsa87.Context.LICENSE_FILE;
    }

    boolean verifies(byte[] publicKey) {
      return machine
          ? MachineFile.parse(pem).verify(LicenseScheme.ML_DSA_87_SIGN, publicKey)
          : LicenseFile.parse(pem).verify(publicKey);
    }

    @Override
    public String toString() {
      return name;
    }
  }

  static Stream<Vector> vectors() {
    return Stream.of(
        new Vector("licence file, plain", MlDsaVectors.plainLicencePem(), false),
        new Vector("licence file, encrypted", MlDsaVectors.encryptedLicencePem(), false),
        new Vector("machine file", MlDsaVectors.machinePem(), true));
  }

  @Test
  void theContextStringsAreTheOnesTheServerSignsWith() {
    assertThat(MlDsa87.Context.LICENSE_FILE.value())
        .isEqualTo(MlDsaVectors.context("license_file")).isEqualTo("tamga/license-file/v1");
    assertThat(MlDsa87.Context.MACHINE_FILE.value())
        .isEqualTo(MlDsaVectors.context("machine_file")).isEqualTo("tamga/machine-file/v1");
    assertThat(MlDsa87.Context.OFFLINE_PROOF.value())
        .isEqualTo(MlDsaVectors.context("offline_proof")).isEqualTo("tamga/offline-proof/v3");
    assertThat(MlDsa87.Context.VALIDATION_RESPONSE.value())
        .isEqualTo(MlDsaVectors.context("validation_response"))
        .isEqualTo("tamga/validation-response/v1");
  }

  @ParameterizedTest
  @MethodSource("vectors")
  void theServersSignatureVerifiesUnderTheSharedKey(Vector vector) {
    assertThat(vector.signature()).hasSize(MlDsa87.SIGNATURE_LENGTH).hasSize(4627);
    assertThat(vector.verifies(MlDsaVectors.publicKey())).isTrue();
    assertThat(MlDsa87.verify(MlDsaVectors.publicKey(), vector.message(), vector.signature(),
        vector.context())).isTrue();
  }

  @ParameterizedTest
  @MethodSource("vectors")
  void theSameSignatureFailsUnderEveryOtherContext(Vector vector) {
    for (MlDsa87.Context context : MlDsa87.Context.values()) {
      if (context != vector.context()) {
        assertThat(MlDsa87.verify(MlDsaVectors.publicKey(), vector.message(), vector.signature(),
            context)).as(context.value()).isFalse();
      }
    }
  }

  @ParameterizedTest
  @MethodSource("vectors")
  void theAlgIsOneOfTheTwoMlDsaForms(Vector vector) {
    assertThat(vector.certificate().get("alg").asText())
        .isIn("base64+ml-dsa-87", "aes-256-gcm+ml-dsa-87");
  }

  @ParameterizedTest
  @MethodSource("vectors")
  void tamperedMessageDoesNotVerify(Vector vector) {
    byte[] message = vector.message();
    message[message.length / 2] ^= 0x01;

    assertThat(MlDsa87.verify(MlDsaVectors.publicKey(), message, vector.signature(),
        vector.context())).isFalse();
  }

  @ParameterizedTest
  @MethodSource("vectors")
  void tamperedSignatureDoesNotVerify(Vector vector) {
    for (int index : new int[] {0, 1000, 4000, 4626}) {
      byte[] signature = vector.signature();
      signature[index] ^= 0x01;

      assertThat(MlDsa87.verify(MlDsaVectors.publicKey(), vector.message(), signature,
          vector.context())).as("byte " + index).isFalse();
    }
  }

  @ParameterizedTest
  @MethodSource("vectors")
  void anotherAccountsKeyDoesNotVerify(Vector vector) {
    byte[] other = Base64.getDecoder().decode(MlDsaVectors.otherPublicKeyBase64());

    assertThat(vector.verifies(other)).isFalse();
  }

  @ParameterizedTest
  @MethodSource("vectors")
  void truncatedOrExtendedSignatureDoesNotVerify(Vector vector) {
    byte[] signature = vector.signature();

    assertThat(MlDsa87.verify(MlDsaVectors.publicKey(), vector.message(),
        Arrays.copyOf(signature, 4626), vector.context())).isFalse();
    assertThat(MlDsa87.verify(MlDsaVectors.publicKey(), vector.message(),
        Arrays.copyOf(signature, 4628), vector.context())).isFalse();
  }

  @ParameterizedTest
  @MethodSource("vectors")
  void everyEarlierAlgIsRefusedEvenWithGoodSignature(Vector vector) {
    byte[] publicKey = MlDsaVectors.publicKey();
    JsonNode certificate = vector.certificate();

    for (String alg : new String[] {"base64+ed25519+v2", "aes-256-gcm+ed25519+v2",
        "base64+ecdsa-p256+v2", "base64+rsa-sha256+v2", "base64+ecdsa-p384-sha384",
        "aes-256-gcm+ecdsa-p384-sha384", "base64+ml-dsa-87+v2", "base64+ml-dsa-65"}) {
      String pem = vector.machine
          ? CheckoutFixture.wrapMachinePem(certificate.get("enc").asText(),
              certificate.get("sig").asText(), alg)
          : CheckoutFixture.wrapLicensePem(certificate.get("enc").asText(),
              certificate.get("sig").asText(), alg);

      assertThatThrownBy(() -> {
        if (vector.machine) {
          MachineFile.parse(pem).verify(LicenseScheme.ML_DSA_87_SIGN, publicKey);
        } else {
          LicenseFile.parse(pem).verify(publicKey);
        }
      }).as(alg).isInstanceOf(TamgaCheckoutException.UnsupportedAlgorithmException.class);
    }
  }

  @Test
  void theEncryptedLicenceVectorDecryptsToTheSignedPayload() {
    JsonNode certificate = new Vector("encrypted", MlDsaVectors.encryptedLicencePem(), false)
        .certificate();
    byte[] blob = Base64.getDecoder().decode(certificate.get("enc").asText());
    byte[] key = Hkdf.deriveLicenseFileKey(MlDsaVectors.encryptedLicenceKey());

    byte[] nonce = Arrays.copyOfRange(blob, 0, AesGcm.NONCE_LENGTH);
    byte[] ciphertext =
        Arrays.copyOfRange(blob, AesGcm.NONCE_LENGTH, blob.length - AesGcm.TAG_LENGTH);
    byte[] tag = Arrays.copyOfRange(blob, blob.length - AesGcm.TAG_LENGTH, blob.length);
    String plaintext =
        new String(AesGcm.open(key, nonce, ciphertext, tag), StandardCharsets.UTF_8);

    assertThat(plaintext).isEqualTo(MlDsaVectors.encryptedLicencePayload());
  }

  @Test
  void theEncryptedLicenceVectorVerifiesEndToEndThroughTheKeySet() {
    SigningKeySet keys = SigningKeySet.ofPublicKeys(MlDsaVectors.publicKeyBase64());

    VerifiedLicenseFile verified = LicenseFile.parse(MlDsaVectors.encryptedLicencePem())
        .verifyWithClaims(keys, MlDsaVectors.encryptedLicenceKey(),
            LicenseVerifyOptions.builder().nowUnixSeconds(verifiedAt()).build());

    assertThat(verified.key().keyId()).isEqualTo(MlDsaVectors.keyId());
    assertThat(verified.claims().keyId()).isEqualTo(MlDsaVectors.keyId());
  }

  /**
   * The server's machine vector carries every attribute the real resource serializes, so it must
   * pass the whole verify path (signature, claims, fingerprint, required ids), not only the
   * signature step.
   */
  @Test
  void theMachineVectorVerifiesEndToEndThroughTheKeySet() {
    SigningKeySet keys = SigningKeySet.ofPublicKeys(MlDsaVectors.publicKeyBase64());

    VerifiedMachineFile verified = MachineFile.parse(MlDsaVectors.machinePem())
        .verifyWithClaims(keys, MlDsaVectors.encryptedLicenceKey(), fingerprint(), verifiedAt());

    assertMachineMatchesThePayload(verified.machine());
    assertThat(verified.key().keyId()).isEqualTo(MlDsaVectors.keyId());
    assertThat(verified.claims().keyId()).isEqualTo(MlDsaVectors.keyId());
    assertThat(verified.claims().id()).isEqualTo(payloadMeta(MlDsaVectors.machinePayload(), "jti"));
  }

  @Test
  void theMachineVectorVerifiesEndToEndAgainstThePinnedPublicKey() {
    Machine.MachineWithClaims verified = MachineFile.parse(MlDsaVectors.machinePem())
        .verifyWithClaims(LicenseScheme.ML_DSA_87_SIGN, MlDsaVectors.publicKey(),
            MlDsaVectors.encryptedLicenceKey(), fingerprint(), verifiedAt());

    assertMachineMatchesThePayload(verified.machine());
    assertThat(verified.claims().keyId()).isEqualTo(MlDsaVectors.keyId());
  }

  @Test
  void theMachineVectorIsRefusedForAnotherFingerprint() {
    MachineFile file = MachineFile.parse(MlDsaVectors.machinePem());
    String other = fingerprint().replace('f', 'e');

    assertThatThrownBy(() -> file.verifyWithClaims(
        SigningKeySet.ofPublicKeys(MlDsaVectors.publicKeyBase64()),
        MlDsaVectors.encryptedLicenceKey(), other, verifiedAt()))
        .isInstanceOf(TamgaCheckoutException.class)
        .isNotInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void thePlainLicenceVectorVerifiesEndToEndThroughTheKeySet() {
    SigningKeySet keys = SigningKeySet.ofPublicKeys(MlDsaVectors.publicKeyBase64());

    VerifiedLicenseFile verified = LicenseFile.parse(MlDsaVectors.plainLicencePem())
        .verifyWithClaims(keys, MlDsaVectors.encryptedLicenceKey(),
            LicenseVerifyOptions.builder().nowUnixSeconds(verifiedAt()).build());

    JsonNode attributes = payloadAttributes(MlDsaVectors.plainLicencePayload());
    assertThat(verified.license().policyId()).isEqualTo(attributes.get("policy_id").asText());
    assertThat(verified.license().productId()).isEqualTo(attributes.get("product_id").asText());
    assertThat(verified.claims().keyId()).isEqualTo(MlDsaVectors.keyId());
  }

  private static void assertMachineMatchesThePayload(Machine machine) {
    JsonNode payload = readJson(MlDsaVectors.machinePayload());
    JsonNode attributes = payload.path("data").path("attributes");
    assertThat(machine.id()).isEqualTo(payload.path("data").path("id").asText());
    assertThat(machine.licenseId()).isEqualTo(attributes.get("license_id").asText());
    assertThat(machine.policyId()).isEqualTo(attributes.get("policy_id").asText());
    assertThat(machine.fingerprint()).isEqualTo(fingerprint());
    assertThat(machine.hostname()).isEqualTo(attributes.get("hostname").asText());
    assertThat(machine.cores()).isEqualTo(attributes.get("cores").asInt());
  }

  @Test
  void thePlainLicenceVectorPayloadNamesTheSharedKey() {
    JsonNode certificate =
        new Vector("plain", MlDsaVectors.plainLicencePem(), false).certificate();
    String payload = new String(Base64.getDecoder().decode(certificate.get("enc").asText()),
        StandardCharsets.UTF_8);

    assertThat(payload).isEqualTo(MlDsaVectors.plainLicencePayload())
        .contains("\"kid\":\"" + MlDsaVectors.keyId() + "\"");
  }

  @Test
  void setBuiltFromTheVectorKeyRecognisesTheKidTheFilesNameAndNoOther() {
    SigningKeySet set = SigningKeySet.ofPublicKeys(MlDsaVectors.publicKeyBase64());

    assertThat(set.contains(MlDsaVectors.keyId())).isTrue();
    assertThat(set.keyIds()).containsExactly("b3ff80b967190625");
    assertThat(MlDsa87.keyId(MlDsaVectors.publicKey())).isEqualTo(MlDsaVectors.keyId());
    assertThat(SigningKeySet.ofPublicKeys(MlDsaVectors.otherPublicKeyBase64())
        .contains(MlDsaVectors.keyId())).isFalse();
  }

  // ------------------------------------------------------------------ wrong_context (must fail)

  @Test
  void machineFileSignedUnderTheLicenceContextIsRejectedByTheMachineReader() {
    MachineFile file =
        MachineFile.parse(MlDsaVectors.wrongContext("machine_file_signed_as_licence_file"));

    assertThat(file.verify(LicenseScheme.ML_DSA_87_SIGN, MlDsaVectors.publicKey())).isFalse();
    assertThatThrownBy(() -> file.verifyWithClaims(
        SigningKeySet.ofPublicKeys(MlDsaVectors.publicKeyBase64()), null, fingerprint(),
        verifiedAt())).isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void machineFileSignedWithTheEmptyContextIsRejectedByTheMachineReader() {
    MachineFile file =
        MachineFile.parse(MlDsaVectors.wrongContext("machine_file_signed_with_empty_context"));

    assertThat(file.verify(LicenseScheme.ML_DSA_87_SIGN, MlDsaVectors.publicKey())).isFalse();
    assertThatThrownBy(() -> file.verifyWithClaims(
        SigningKeySet.ofPublicKeys(MlDsaVectors.publicKeyBase64()), null, fingerprint(),
        verifiedAt())).isInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  @Test
  void licenceFileSignedUnderTheMachineContextIsRejectedByTheLicenceReader() {
    LicenseFile file =
        LicenseFile.parse(MlDsaVectors.wrongContext("licence_file_signed_as_machine_file"));

    assertThat(file.verify(MlDsaVectors.publicKey())).isFalse();
    assertThatThrownBy(() -> file.verifyWithClaims(
        SigningKeySet.ofPublicKeys(MlDsaVectors.publicKeyBase64()),
        MlDsaVectors.encryptedLicenceKey(), verifiedAt()))
        .isExactlyInstanceOf(TamgaCheckoutException.SignatureVerificationException.class);
  }

  // --------------------------------------------- cross-kind: the caller's kind picks the context

  @Test
  void genuineMachineFileIsRejectedByTheLicenceReaderAsItIsAndRelabelled() {
    String machinePem = MlDsaVectors.machinePem();
    assertThatThrownBy(() -> LicenseFile.parse(machinePem))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);

    LicenseFile relabelled = LicenseFile.parse(machinePem
        .replace("BEGIN MACHINE FILE", "BEGIN LICENSE FILE")
        .replace("END MACHINE FILE", "END LICENSE FILE"));
    assertThat(relabelled.verify(MlDsaVectors.publicKey())).isFalse();
  }

  @Test
  void genuineLicenceFileIsRejectedByTheMachineReaderAsItIsAndRelabelled() {
    String licencePem = MlDsaVectors.plainLicencePem();
    assertThatThrownBy(() -> MachineFile.parse(licencePem))
        .isInstanceOf(TamgaCheckoutException.OfflineFileFormatException.class);

    MachineFile relabelled = MachineFile.parse(licencePem
        .replace("BEGIN LICENSE FILE", "BEGIN MACHINE FILE")
        .replace("END LICENSE FILE", "END MACHINE FILE"));
    assertThat(relabelled.verify(LicenseScheme.ML_DSA_87_SIGN, MlDsaVectors.publicKey()))
        .isFalse();
  }

  /** The vector payloads' {@code iat}, so expiry never depends on the wall clock. */
  private static long verifiedAt() {
    try {
      return JSON.readTree(MlDsaVectors.encryptedLicencePayload()).path("meta").path("iat")
          .asLong();
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  private static JsonNode readJson(String json) {
    try {
      return JSON.readTree(json);
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  private static JsonNode payloadAttributes(String payload) {
    return readJson(payload).path("data").path("attributes");
  }

  private static String payloadMeta(String payload, String member) {
    return readJson(payload).path("meta").path(member).asText();
  }

  private static String fingerprint() {
    try {
      return JSON.readTree(MlDsaVectors.machinePayload()).path("data").path("attributes")
          .path("fingerprint").asText();
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }
}
