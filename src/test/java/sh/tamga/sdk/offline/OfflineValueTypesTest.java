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

  private static BundleInfo bundleWith(int field) {
    return new BundleInfo(field == 0 ? RequestKind.RENEW : RequestKind.ACTIVATE,
        field == 1 ? "j2" : "j", field == 2 ? 11L : 10L, field == 3 ? Long.valueOf(6) : 5L,
        field == 4 ? "key2" : "key", field == 5 ? "lic2" : "lic", field == 6 ? "mac2" : "mac",
        field == 7 ? "nonce2" : "nonce", field == 8 ? "digest2" : "digest");
  }

  @Test
  void bundleInfoDiffersInEveryField() {
    BundleInfo base = bundle("j", 5L);

    for (int field = 0; field <= 8; field++) {
      assertThat(bundleWith(field)).as("field %d", field).isNotEqualTo(base);
    }
    assertThat(base).isEqualTo(new BundleInfo(RequestKind.ACTIVATE, "j", 10L, 5L, "key", "lic",
        "mac", "nonce", "digest"));
  }

  private static OfflineRequest requestWith(int field) {
    return new OfflineRequest(field == 0 ? RequestKind.RENEW : RequestKind.DEACTIVATE,
        field == 1 ? "tor1.y" : "tor1.x", field == 2 ? "other.txt" : "file.txt",
        field == 3 ? "https://x/z" : "https://x/y", field == 4 ? "n2" : "n",
        field == 5 ? "d2" : "digest");
  }

  @Test
  void offlineRequestDiffersInEveryField() {
    OfflineRequest base = requestWith(-1);

    for (int field = 0; field <= 5; field++) {
      assertThat(requestWith(field)).as("field %d", field).isNotEqualTo(base);
    }
    assertThat(base).isEqualTo(requestWith(-1)).isNotEqualTo(null).isNotEqualTo("x");
    assertThat(base).isEqualTo(base);
  }

  private static MachineInfo machineWith(int field) {
    return MachineInfo.builder().name(field == 0 ? "n2" : "n").hostname(field == 1 ? "h2" : "h")
        .platform(field == 2 ? "p2" : "p").cores(field == 3 ? 2 : 1).memory(field == 4 ? 2L : 1L)
        .disk(field == 5 ? 2L : 1L).build();
  }

  @Test
  void machineInfoDiffersInEveryField() {
    MachineInfo base = machineWith(-1);

    for (int field = 0; field <= 5; field++) {
      assertThat(machineWith(field)).as("field %d", field).isNotEqualTo(base);
    }
    assertThat(base).isEqualTo(machineWith(-1)).isNotEqualTo(null).isNotEqualTo("x");
    assertThat(base).isEqualTo(base);
  }

  @Test
  void deactivationReceiptDiffersInEveryFieldAndTypeChecks() {
    DeactivationReceipt base = new DeactivationReceipt("j", request("n"), 7L);

    assertThat(base).isNotEqualTo(new DeactivationReceipt("k", request("n"), 7L))
        .isNotEqualTo(null).isNotEqualTo("x");
    assertThat(base).isEqualTo(base);
  }

  @Test
  void statusDiffersInEveryFieldAndTypeChecks() {
    OfflineStatus installed = OfflineStatus.installed(9L);

    assertThat(installed).isNotEqualTo(OfflineStatus.installed(10L)).isNotEqualTo(null)
        .isNotEqualTo("x");
    assertThat(installed).isEqualTo(installed);
    assertThat(OfflineStatus.tombstoned()).isNotEqualTo(OfflineStatus.none());
  }
}
