package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.fingerprint.WindowsRetry.Attempt;

/** The retry, overflow and error-code decisions, which a healthy runner never reaches. */
class WindowsRetryTest {

  private static final int MAX = 1 << 20;

  private static Reason reasonOf(NativeFailure failure) {
    return failure.toOutcome().reason();
  }

  @Test
  void adapterQueryReturnCodeIsOneOfFourSteps() {
    assertThat(WindowsRetry.adapters(0)).isEqualTo(WindowsRetry.Step.DONE);
    assertThat(WindowsRetry.adapters(111)).isEqualTo(WindowsRetry.Step.GROW);
    assertThat(WindowsRetry.adapters(232)).isEqualTo(WindowsRetry.Step.EMPTY);
    assertThat(WindowsRetry.adapters(5)).isEqualTo(WindowsRetry.Step.FAIL);
    assertThat(WindowsRetry.adapters(87)).isEqualTo(WindowsRetry.Step.FAIL);
  }

  @Test
  void win32CodesMapToTheirReasonAndZeroCodeIsBadLength() {
    assertThat(reasonOf(WindowsRetry.failure(5))).isEqualTo(Reason.PERMISSION_DENIED);
    assertThat(reasonOf(WindowsRetry.failure(2))).isEqualTo(Reason.MISSING);
    assertThat(reasonOf(WindowsRetry.failure(3))).isEqualTo(Reason.MISSING);
    assertThat(reasonOf(WindowsRetry.failure(1117))).isEqualTo(Reason.IO_ERROR);
    assertThat(WindowsRetry.failure(1117).toOutcome().osErrorCode()).isEqualTo(1117);
    assertThat(WindowsRetry.failure(0).toOutcome().osErrorCode()).isEqualTo(24);
    assertThat(NativeFailure.windows(5).osErrorCode()).isEqualTo(5);
    assertThat(NativeFailure.other(7).toOutcome().reason()).isEqualTo(Reason.IO_ERROR);
  }

  @Test
  void theFirmwareSizeQueryNeedsPositiveSize() throws NativeFailure {
    assertThat(WindowsRetry.firmwareInitialSize(8192, 0)).isEqualTo(8192);
    assertThatThrownBy(() -> WindowsRetry.firmwareInitialSize(0, 5))
        .isInstanceOfSatisfying(NativeFailure.class,
            e -> assertThat(reasonOf(e)).isEqualTo(Reason.PERMISSION_DENIED));
    assertThatThrownBy(() -> WindowsRetry.firmwareInitialSize(-1, 0))
        .isInstanceOfSatisfying(NativeFailure.class,
            e -> assertThat(e.osErrorCode()).isEqualTo(24));
  }

  @Test
  void firmwareResultIsDoneTooSmallOrFailed() throws NativeFailure {
    assertThat(WindowsRetry.<String>negotiate(10, MAX, 3,
        size -> WindowsRetry.firmware(10, size, 0, () -> "table"))).isEqualTo("table");
    assertThat(WindowsRetry.<String>negotiate(10, MAX, 3, size -> size < 30
        ? WindowsRetry.firmware(30, size, 0, () -> "x")
        : WindowsRetry.firmware(30, size, 0, () -> "grown"))).isEqualTo("grown");
    assertThatThrownBy(() -> WindowsRetry.negotiate(10, MAX, 3,
        size -> WindowsRetry.<String>firmware(0, size, 1117, () -> "x")))
        .isInstanceOfSatisfying(NativeFailure.class,
            e -> assertThat(e.osErrorCode()).isEqualTo(1117));
  }

  @Test
  void ioctlThatSaysMoreDataOrInsufficientBufferGrowsAndAnythingElseFails()
      throws NativeFailure {
    for (int code : new int[] {234, 122}) {
      int[] sizes = new int[3];
      int[] calls = {0};
      String result = WindowsRetry.<String>negotiate(4096, MAX, 8, size -> {
        sizes[calls[0]++] = size;
        return size < 16384 ? WindowsRetry.<String>ioctl(false, code, () -> "x")
            : WindowsRetry.ioctl(true, 0, () -> "ok");
      });
      assertThat(result).isEqualTo("ok");
      assertThat(Arrays.copyOf(sizes, calls[0])).containsExactly(4096, 16384);
    }
    assertThatThrownBy(() -> WindowsRetry.negotiate(4096, MAX, 8,
        size -> WindowsRetry.<String>ioctl(false, 5, () -> "x")))
        .isInstanceOfSatisfying(NativeFailure.class,
            e -> assertThat(reasonOf(e)).isEqualTo(Reason.PERMISSION_DENIED));
  }

  @Test
  void bufferThatKeepsBeingTooSmallStopsAtTheCapTheRetryLimitOrAnAbsurdRequest() {
    int[] calls = {0};
    assertThatThrownBy(() -> WindowsRetry.negotiate(4096, 16384, 8, size -> {
      calls[0]++;
      return WindowsRetry.<String>ioctl(false, 234, () -> "x");
    })).isInstanceOfSatisfying(NativeFailure.class,
        e -> assertThat(e.osErrorCode()).isEqualTo(122));
    assertThat(calls[0]).isEqualTo(2);

    int[] retries = {0};
    assertThatThrownBy(() -> WindowsRetry.negotiate(1, Integer.MAX_VALUE, 3, size -> {
      retries[0]++;
      return WindowsRetry.<String>ioctl(false, 234, () -> "x");
    })).isInstanceOf(NativeFailure.class);
    assertThat(retries[0]).isEqualTo(3);

    assertThatThrownBy(() -> WindowsRetry.negotiate(0, MAX, 3,
        size -> WindowsRetry.done("x"))).isInstanceOf(NativeFailure.class);
    assertThatThrownBy(() -> WindowsRetry.negotiate(MAX + 1, MAX, 3,
        size -> WindowsRetry.done("x"))).isInstanceOf(NativeFailure.class);
    assertThatThrownBy(() -> WindowsRetry.negotiate(10, MAX, 3,
        size -> WindowsRetry.<String>tooSmall(MAX * 2))).isInstanceOf(NativeFailure.class);
  }

  @Test
  void adapterQueryOverflowGrowsToTheReportedSizeNoDataIsAnEmptyListAndAnErrorFails()
      throws NativeFailure {
    List<Integer> sizes = new ArrayList<>();
    List<String> walked = WindowsRetry.<List<String>>negotiate(16384, MAX, 8, size -> {
      sizes.add(size);
      return size < 40000
          ? WindowsRetry.adapterQuery(111, 40000, () -> Collections.singletonList("x"),
              Collections::<String>emptyList)
          : WindowsRetry.adapterQuery(0, size, () -> Collections.singletonList("walked"),
              Collections::<String>emptyList);
    });
    assertThat(walked).containsExactly("walked");
    assertThat(sizes).containsExactly(16384, 40000);

    assertThat(WindowsRetry.<List<String>>negotiate(16384, MAX, 8,
        size -> WindowsRetry.adapterQuery(232, 0, () -> Collections.singletonList("x"),
            Collections::<String>emptyList))).isEmpty();
    assertThatThrownBy(() -> WindowsRetry.negotiate(16384, MAX, 8,
        size -> WindowsRetry.adapterQuery(87, 0, () -> Collections.singletonList("x"),
            Collections::<String>emptyList)))
        .isInstanceOfSatisfying(NativeFailure.class,
            e -> assertThat(e.osErrorCode()).isEqualTo(87));
  }

  @Test
  void registryReadReturnsOnlyStringGrowsOnMoreDataAndFailsOnAnythingElse()
      throws NativeFailure {
    assertThat(WindowsRetry.<String>negotiate(256, 65536, 8,
        size -> WindowsRetry.registry(0, true, 10, () -> "text"))).isEqualTo("text");
    assertThat(WindowsRetry.<String>negotiate(256, 65536, 8,
        size -> WindowsRetry.registry(0, false, 10, () -> "binary"))).isNull();
    List<Integer> sizes = new ArrayList<>();
    String grown = WindowsRetry.<String>negotiate(256, 65536, 8, size -> {
      sizes.add(size);
      return size < 1000 ? WindowsRetry.<String>registry(234, true, 1000, () -> "x")
          : WindowsRetry.registry(0, true, 10, () -> "grown");
    });
    assertThat(grown).isEqualTo("grown");
    assertThat(sizes).containsExactly(256, 1000);
    assertThatThrownBy(() -> WindowsRetry.negotiate(256, 65536, 8,
        size -> WindowsRetry.<String>registry(5, true, 0, () -> "x")))
        .isInstanceOfSatisfying(NativeFailure.class,
            e -> assertThat(reasonOf(e)).isEqualTo(Reason.PERMISSION_DENIED));
    assertThatThrownBy(() -> WindowsRetry.negotiate(256, 65536, 8,
        size -> WindowsRetry.<String>registry(234, true, 70000, () -> "x")))
        .isInstanceOf(NativeFailure.class);
  }
}
