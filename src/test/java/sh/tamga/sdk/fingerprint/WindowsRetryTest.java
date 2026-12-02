package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** The retry and empty-result decisions, which a healthy runner never reaches. */
class WindowsRetryTest {

  @Test
  void adapterQueryReturnCodeIsOneOfFourSteps() {
    assertThat(WindowsRetry.adapters(0)).isEqualTo(WindowsRetry.Step.DONE);
    assertThat(WindowsRetry.adapters(111)).isEqualTo(WindowsRetry.Step.GROW);
    assertThat(WindowsRetry.adapters(232)).isEqualTo(WindowsRetry.Step.EMPTY);
    assertThat(WindowsRetry.adapters(5)).isEqualTo(WindowsRetry.Step.FAIL);
    assertThat(WindowsRetry.adapters(87)).isEqualTo(WindowsRetry.Step.FAIL);
  }

  @Test
  void bufferThatIsTooSmallGrowsFourfoldUpToTheCapAndThenGivesUp() {
    int max = 1 << 20;

    assertThat(WindowsRetry.nextIoctlSize(234, 4096, max)).isEqualTo(16384);
    assertThat(WindowsRetry.nextIoctlSize(122, 4096, max)).isEqualTo(16384);
    assertThat(WindowsRetry.nextIoctlSize(234, 600_000, max)).isEqualTo(max);
    assertThat(WindowsRetry.nextIoctlSize(234, max, max)).isEqualTo(-1);
    assertThat(WindowsRetry.nextIoctlSize(5, 4096, max)).isEqualTo(-1);
    assertThat(WindowsRetry.nextIoctlSize(2, 4096, max)).isEqualTo(-1);
    assertThat(WindowsRetry.nextIoctlSize(234, Integer.MAX_VALUE / 2 + 1, Integer.MAX_VALUE))
        .isEqualTo(Integer.MAX_VALUE);
  }
}
