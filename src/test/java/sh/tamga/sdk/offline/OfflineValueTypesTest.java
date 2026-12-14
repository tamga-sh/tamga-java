package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** The public value types compare by value, so they can be kept in sets and asserted on. */
class OfflineValueTypesTest {

  private static BundleInfo bundle(String jti, Long expiresAt) {
    return new BundleInfo(RequestKind.ACTIVATE, jti, 10L, expiresAt, "key", "lic", "mac", "nonce",
        "digest");
  }

  private static OfflineRequest request(String nonce) {
    return new OfflineRequest(RequestKind.DEACTIVATE, "tor1.x", "file.txt", "https://x/y", nonce,
        "digest");
  }

  private static MachineInfo machine(String name, Integer cores) {
    return MachineInfo.builder().name(name).hostname("h").platform("linux").cores(cores)
        .memory(8L).disk(100L).build();
  }

  @Test
  void bundleInfosWithTheSameFieldsAreEqual() {
    assertThat(bundle("j", 5L)).isEqualTo(bundle("j", 5L)).hasSameHashCodeAs(bundle("j", 5L));
    assertThat(bundle("j", 5L)).isNotEqualTo(bundle("k", 5L)).isNotEqualTo(bundle("j", null))
        .isNotEqualTo(null).isNotEqualTo("j");
    BundleInfo same = bundle("j", 5L);
    assertThat(same).isEqualTo(same);
  }

  @Test
  void requestsAndReceiptsCompareByValue() {
    assertThat(request("n")).isEqualTo(request("n")).hasSameHashCodeAs(request("n"))
        .isNotEqualTo(request("m"));
    DeactivationReceipt receipt = new DeactivationReceipt("j", request("n"), 7L);

    assertThat(receipt).isEqualTo(new DeactivationReceipt("j", request("n"), 7L))
        .hasSameHashCodeAs(new DeactivationReceipt("j", request("n"), 7L))
        .isNotEqualTo(new DeactivationReceipt("j", request("n"), 8L))
        .isNotEqualTo(new DeactivationReceipt("j", request("m"), 7L));
  }

  @Test
  void machineInfosCompareByValue() {
    assertThat(machine("a", 4)).isEqualTo(machine("a", 4)).hasSameHashCodeAs(machine("a", 4))
        .isNotEqualTo(machine("b", 4)).isNotEqualTo(machine("a", 2))
        .isNotEqualTo(MachineInfo.none());
    assertThat(MachineInfo.none()).isEqualTo(MachineInfo.none());
  }

  @Test
  void statusesCompareByValueAndExpiryIsAnOptional() {
    assertThat(OfflineStatus.installed(9L)).isEqualTo(OfflineStatus.installed(9L))
        .hasSameHashCodeAs(OfflineStatus.installed(9L))
        .isNotEqualTo(OfflineStatus.installed(null)).isNotEqualTo(OfflineStatus.none());
    assertThat(OfflineStatus.pending(RequestKind.RENEW))
        .isEqualTo(OfflineStatus.pending(RequestKind.RENEW))
        .isNotEqualTo(OfflineStatus.pending(RequestKind.ACTIVATE));
    assertThat(OfflineStatus.installed(9L).expiry()).hasValue(9L);
    assertThat(OfflineStatus.installed(null).expiry()).isEmpty();
    assertThat(OfflineStatus.none().expiry()).isEmpty();
  }
}
