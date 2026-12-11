package sh.tamga.sdk.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Instant;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.MachineFile;
import sh.tamga.sdk.checkout.MachineVerifyOptions;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.checkout.VerifiedMachineFile;

class TestPayloadsTest {

  private static final ObjectMapper JSON = new ObjectMapper();

  private static JsonNode parse(byte[] json) {
    try {
      return JSON.readTree(json);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @Test
  void everyMachinePayloadFieldIsOverridable() {
    TestSigningKey signer = TestSigningKey.generate();
    SigningKeySet keys = TestKeySets.active(signer);
    long issued = Instant.now().getEpochSecond() - 5;
    TestPayloads.MachinePayload payload = TestPayloads.machine().id("mach-x")
        .fingerprint("fp-x").licenseId("lic-x").policyId("pol-x").heartbeatStatus("ALIVE")
        .attribute("platform", "linux-x86_64").issuedAt(issued).expiresAt(issued + 600)
        .jti("jti-x").kid("0123456789abcdef");

    VerifiedMachineFile verified = MachineFile.parse(TestFiles.plainMachineFile(signer, payload))
        .verifyWithClaims(keys, "unused", "fp-x", MachineVerifyOptions.defaults());

    assertThat(verified.machine().id()).isEqualTo("mach-x");
    assertThat(verified.machine().licenseId()).isEqualTo("lic-x");
    assertThat(verified.machine().policyId()).isEqualTo("pol-x");
    assertThat(verified.machine().platform()).isEqualTo("linux-x86_64");
    assertThat(verified.claims().issuedAt()).isEqualTo(issued);
    assertThat(verified.claims().expiresAt()).isEqualTo(issued + 600);
    assertThat(verified.claims().id()).isEqualTo("jti-x");
    assertThat(verified.claims().keyId()).isEqualTo("0123456789abcdef");
  }

  @Test
  void machinePayloadWithoutAnExpiryCarriesNoExpClaim() {
    JsonNode meta = parse(TestPayloads.machine().expiresAt(null).toJson()).get("meta");

    assertThat(meta.has("exp")).isFalse();
    assertThat(meta.get("kid").asText()).hasSize(16);
  }

  @Test
  void licensePayloadSerialisesEntitlementsAsGivenAndKeepsDefaultsOtherwise() {
    JsonNode json = parse(TestPayloads.license().entitlements(Arrays.asList("A", "B")).toJson());

    assertThat(json.at("/data/type").asText()).isEqualTo("licenses");
    assertThat(json.at("/data/attributes/entitlements")).hasSize(2);
    assertThat(json.at("/data/attributes/suspended").asBoolean()).isFalse();
    assertThat(json.at("/data/attributes/expiry").isMissingNode()).isTrue();
  }

  @Test
  void anAttributeThatCannotBeSerialisedIsRefused() {
    TestPayloads.LicensePayload payload = TestPayloads.license().attribute("bad", new Object());

    assertThatThrownBy(payload::toJson).isInstanceOf(IllegalArgumentException.class);
  }
}
