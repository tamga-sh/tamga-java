package sh.tamga.sdk;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import sh.tamga.sdk.model.ActivationResult;
import sh.tamga.sdk.model.CreateMachineOptions;
import sh.tamga.sdk.model.HeartbeatSequenceStatus;
import sh.tamga.sdk.model.ValidationResult;
import sh.tamga.sdk.offline.MemoryStateBackend;

/**
 * Integration tests against a real server. They need {@code TAMGA_TEST_URL}, {@code
 * TAMGA_TEST_ACCOUNT} and {@code TAMGA_TEST_LICENSE_KEY} and are not run without all three. The
 * license must allow one more machine; the test removes the one it creates.
 */
@EnabledIfEnvironmentVariable(named = "TAMGA_TEST_URL", matches = ".+")
@EnabledIfEnvironmentVariable(named = "TAMGA_TEST_ACCOUNT", matches = ".+")
@EnabledIfEnvironmentVariable(named = "TAMGA_TEST_LICENSE_KEY", matches = ".+")
class LiveServerTest {

  @Test
  void installationActivatesAndHeartbeatsWithSequence() {
    String key = System.getenv("TAMGA_TEST_LICENSE_KEY");
    TamgaClient client = TamgaClient.builder(System.getenv("TAMGA_TEST_ACCOUNT"))
        .host(System.getenv("TAMGA_TEST_URL"))
        .auth(AuthTransport.licenseKey(key))
        .build();
    ValidationResult license = client.validateByKey(key);
    InstallationIdentity identity = InstallationIdentity.loadOrCreate(new MemoryStateBackend());

    ActivationResult activation = client.activateMachine(
        CreateMachineOptions.ofInstallation(identity, license.license().id()), null);
    String machineId = activation.machine().id();
    try {
      assertThat(client.pingHeartbeatWithSequence(machineId, identity.heartbeatSequence())
          .sequenceStatus()).isEqualTo(HeartbeatSequenceStatus.ENROLLED);
      assertThat(client.pingHeartbeatWithSequence(machineId, identity.heartbeatSequence())
          .sequenceStatus()).isEqualTo(HeartbeatSequenceStatus.OK);
    } finally {
      client.deleteMachine(machineId);
    }
  }
}
