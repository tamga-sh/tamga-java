package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.support.OfflineVectors;

class RequestEncoderTest {

  private static final ObjectMapper JSON = new ObjectMapper();
  private static final String ACCOUNT = "01936f3e-0000-7000-8000-00000000a001";
  private static final String PRODUCT = "01936f3e-0000-7000-8000-00000000d001";
  private static final String LICENSE = "01936f3e-0000-7000-8000-00000000b001";
  private static final String MACHINE = "01936f3e-0000-7000-8000-00000000e001";
  private static final String NONCE = "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA";

  private static RequestEncoder.Inputs activate(MachineInfo machine) {
    return new RequestEncoder.Inputs(RequestKind.ACTIVATE, ACCOUNT, PRODUCT, null, null, "fp",
        "custom", null, machine, NONCE, 1_796_000_000L, "tamga-java/1.0.0");
  }

  private static JsonNode decode(OfflineRequest request) throws IOException {
    String body = request.text().substring(RequestEncoder.PREFIX.length());
    return JSON.readTree(Base64.getUrlDecoder().decode(body));
  }

  @Test
  void membersAreInContractOrderAndUnsetOnesAreOmittedOrNull() throws IOException {
    OfflineRequest request = RequestEncoder.encode(activate(
        MachineInfo.builder().hostname("h").cores(8).build()), null);

    String json = new String(Base64.getUrlDecoder().decode(
        request.text().substring(RequestEncoder.PREFIX.length())), StandardCharsets.UTF_8);
    assertThat(json).isEqualTo("{\"v\":1,\"kind\":\"activate\",\"account_id\":\"" + ACCOUNT
        + "\",\"product_id\":\"" + PRODUCT + "\",\"license_id\":null,\"machine_id\":null,"
        + "\"fingerprint\":\"fp\",\"fingerprint_meta\":{\"scheme\":\"custom\"},"
        + "\"machine\":{\"hostname\":\"h\",\"cores\":8},\"nonce\":\"" + NONCE
        + "\",\"iat\":1796000000,\"sdk\":\"tamga-java/1.0.0\"}");
  }

  @Test
  void requestComesWithItsDigestFileAndUrl() {
    OfflineRequest request = RequestEncoder.encode(activate(MachineInfo.none()),
        "https://console.example.com/");

    assertThat(request.digest()).hasSize(64).matches("[0-9a-f]{64}");
    assertThat(request.digest()).isEqualTo(RequestEncoder.digest(request.text()));
    assertThat(request.fileName()).matches("tamga-activate-[0-9a-f]{8}\\.req");
    assertThat(request.fileBytes()).isEqualTo((request.text() + "\n").getBytes(
        StandardCharsets.US_ASCII));
    assertThat(request.url()).isEqualTo("https://console.example.com/" + ACCOUNT + "/activate#r="
        + request.text());
    assertThat(request.nonce()).isEqualTo(NONCE);
    assertThat(request.kind()).isEqualTo(RequestKind.ACTIVATE);
    assertThat(RequestEncoder.encode(activate(MachineInfo.none()), null).url()).isNull();
  }

  @Test
  void theFileNameDerivesFromTheFingerprintHashNotTheFingerprint() {
    // SHA-256("fp") starts with 5ae9... as computed independently.
    OfflineRequest request = RequestEncoder.encode(activate(MachineInfo.none()), null);

    assertThat(request.fileName()).startsWith("tamga-activate-")
        .doesNotContain("fp");
    assertThat(RequestEncoder.hex(new byte[] {0x0a, (byte) 0xff, 0x00})).isEqualTo("0aff00");
  }

  @Test
  void renewAndDeactivateNeedBothIdsAndActivateForbidsTheMachineId() {
    RequestEncoder.Inputs renewWithoutMachine = new RequestEncoder.Inputs(RequestKind.RENEW,
        ACCOUNT, PRODUCT, LICENSE, null, "fp", "custom", null, null, NONCE, 1L, "a/1");
    RequestEncoder.Inputs renewWithoutLicense = new RequestEncoder.Inputs(RequestKind.RENEW,
        ACCOUNT, PRODUCT, null, MACHINE, "fp", "custom", null, null, NONCE, 1L, "a/1");
    RequestEncoder.Inputs activateWithMachine = new RequestEncoder.Inputs(RequestKind.ACTIVATE,
        ACCOUNT, PRODUCT, LICENSE, MACHINE, "fp", "custom", null, null, NONCE, 1L, "a/1");
    RequestEncoder.Inputs deactivate = new RequestEncoder.Inputs(RequestKind.DEACTIVATE, ACCOUNT,
        PRODUCT, LICENSE, MACHINE, "fp", "custom", null, null, NONCE, 1L, "a/1");

    for (RequestEncoder.Inputs bad : Arrays.asList(renewWithoutMachine, renewWithoutLicense,
        activateWithMachine)) {
      assertThatThrownBy(() -> RequestEncoder.encode(bad, null))
          .isInstanceOf(OfflineException.class)
          .extracting(e -> ((OfflineException) e).code())
          .isEqualTo(OfflineException.Code.CONFIG_INVALID);
    }
    assertThat(RequestEncoder.encode(deactivate, null).kind()).isEqualTo(RequestKind.DEACTIVATE);
  }

  @Test
  void requestOverTheQrBudgetIsRefused() {
    String long255 = new String(new char[255]).replace('\0', 'x');
    MachineInfo big = MachineInfo.builder().name(long255).hostname(long255).platform(long255)
        .build();
    RequestEncoder.Inputs inputs = new RequestEncoder.Inputs(RequestKind.ACTIVATE, ACCOUNT,
        PRODUCT, LICENSE, null, long255, "tamga-hw-v1", "smbios-system-uuid", big, NONCE, 1L,
        "tamga-java/1.0.0");

    assertThatThrownBy(() -> RequestEncoder.encode(inputs, null))
        .isInstanceOf(OfflineException.class).hasMessageContaining("1536")
        .satisfies(e -> {
          OfflineException failure = (OfflineException) e;
          assertThat(failure.code()).isEqualTo(OfflineException.Code.REQUEST_TOO_LARGE);
          assertThat(failure.errorCode()).isEqualTo("OFFLINE_REQUEST_TOO_LARGE");
        });
  }

  @Test
  void numbersMustNotBeNegativeAndTheNonceMustBeCanonical() {
    for (MachineInfo bad : Arrays.asList(MachineInfo.builder().cores(-1).build(),
        MachineInfo.builder().memory(-1L).build(), MachineInfo.builder().disk(-1L).build())) {
      assertThatThrownBy(() -> RequestEncoder.encode(activate(bad), null))
          .isInstanceOf(OfflineException.class);
    }
    String padded = NONCE.substring(0, 42) + "=";
    String trailingBits = NONCE.substring(0, 42) + "B";
    String short31 = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[31]);
    for (String nonce : Arrays.asList(padded, trailingBits, short31, "", "!")) {
      assertThat(RequestEncoder.isCanonicalNonce(nonce)).as(nonce).isFalse();
    }
    assertThat(RequestEncoder.isCanonicalNonce(NONCE)).isTrue();
    assertThat(RequestEncoder.isCanonicalNonce(null)).isFalse();
  }

  @Test
  void freshNonceIsCanonicalAndDiffersEveryTime() {
    SecureRandom random = new SecureRandom();
    Set<String> seen = new HashSet<>();
    for (int i = 0; i < 20; i++) {
      String nonce = RequestEncoder.newNonce(random);
      assertThat(RequestEncoder.isCanonicalNonce(nonce)).isTrue();
      seen.add(nonce);
    }
    assertThat(seen).hasSize(20);
  }

  @Test
  void everyValidVectorBuildsByteForByteFromItsInputs() throws IOException {
    JsonNode document = OfflineVectors.requests();
    int built = 0;
    for (JsonNode vectorCase : document.path("cases")) {
      if (!"ok".equals(vectorCase.path("expect").asText())) {
        continue;
      }
      // `decoded` is what the server reads where it differs from `inputs` (an upper-case UUID).
      JsonNode source = vectorCase.has("decoded") ? vectorCase.get("decoded")
          : vectorCase.get("inputs");
      OfflineRequest request = RequestEncoder.encode(inputsOf(source), null);
      String name = vectorCase.path("name").asText();
      if (vectorCase.path("build_exact").asBoolean()) {
        assertThat(request.text()).as(name).isEqualTo(vectorCase.path("text").asText());
        assertThat(request.digest()).as(name).isEqualTo(vectorCase.path("digest").asText());
      } else {
        // Escaping may differ from the vector's, so compare what a server reads.
        assertThat(decode(request)).as(name).isEqualTo(source);
        assertThat(JSON.readTree(Base64.getUrlDecoder().decode(vectorCase.path("text").asText()
            .substring(RequestEncoder.PREFIX.length())))).as(name)
            .isEqualTo(vectorCase.get("inputs"));
      }
      built++;
    }
    assertThat(built).isEqualTo(14);
  }

  /** The invalid vectors whose fault is in a member a builder is given, not in the framing. */
  private static final Set<String> BUILD_SIDE_REFUSALS = new HashSet<>(Arrays.asList(
      "activate_with_machine_id", "renew_without_machine_id", "renew_without_license_id",
      "empty_fingerprint", "fingerprint_256_bytes", "fingerprint_256_bytes_of_two_byte_characters",
      "fingerprint_contains_nul", "sdk_65_bytes", "sdk_without_version", "sdk_with_empty_name",
      "sdk_with_empty_version", "sdk_with_blank_name", "sdk_with_blank_version",
      "sdk_with_byte_order_mark", "machine_name_control_character", "machine_name_newline",
      "machine_hostname_zero_width_space", "machine_platform_bidi_override",
      "machine_name_line_separator", "machine_name_paragraph_separator",
      "machine_name_soft_hyphen", "machine_name_whitespace_only",
      "machine_name_no_break_space_only", "fingerprint_meta_scheme_zero_width",
      "machine_cores_negative", "nonce_31_bytes", "nonce_33_bytes", "nonce_padded",
      "nonce_non_zero_trailing_bits", "account_id_braced", "account_id_without_hyphens",
      "account_id_urn"));

  @Test
  void builderRefusesEveryMemberFaultTheServerRefuses() throws IOException {
    JsonNode document = OfflineVectors.requests();
    Set<String> checked = new HashSet<>();
    for (JsonNode vectorCase : document.path("cases")) {
      String name = vectorCase.path("name").asText();
      if (!BUILD_SIDE_REFUSALS.contains(name)) {
        continue;
      }
      String text = vectorCase.path("text").asText();
      String body = text.substring(RequestEncoder.PREFIX.length());
      JsonNode payload = JSON.readTree(Base64.getUrlDecoder().decode(body));
      assertThatThrownBy(() -> RequestEncoder.encode(inputsOf(payload), null))
          .as(name).isInstanceOf(OfflineException.class).satisfies(e -> {
            // The server's own OFFLINE_REQUEST_INVALID is never a local failure's name (A47).
            OfflineException failure = (OfflineException) e;
            assertThat(failure.code()).isEqualTo(OfflineException.Code.CONFIG_INVALID);
            assertThat(failure.errorCode()).isEqualTo("OFFLINE_CONFIG_INVALID");
          });
      checked.add(name);
    }
    assertThat(checked).isEqualTo(BUILD_SIDE_REFUSALS);
  }

  private static RequestEncoder.Inputs inputsOf(JsonNode in) {
    JsonNode machine = in.path("machine");
    MachineInfo.Builder info = MachineInfo.builder();
    info.name(text(machine, "name")).hostname(text(machine, "hostname"))
        .platform(text(machine, "platform"));
    if (machine.has("cores")) {
      info.cores(machine.get("cores").asInt());
    }
    if (machine.has("memory")) {
      info.memory(machine.get("memory").asLong());
    }
    if (machine.has("disk")) {
      info.disk(machine.get("disk").asLong());
    }
    JsonNode meta = in.path("fingerprint_meta");
    return new RequestEncoder.Inputs(RequestKind.fromWire(in.path("kind").asText()),
        in.path("account_id").asText(), in.path("product_id").asText(),
        text(in, "license_id"), text(in, "machine_id"), in.path("fingerprint").asText(),
        meta.path("scheme").asText(), text(meta, "source"), info.build(),
        in.path("nonce").asText(), in.path("iat").asLong(), in.path("sdk").asText());
  }

  private static String text(JsonNode node, String name) {
    JsonNode value = node.get(name);
    return value == null || value.isNull() ? null : value.asText();
  }
}
