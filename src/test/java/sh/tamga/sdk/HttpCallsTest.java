package sh.tamga.sdk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.InterruptedIOException;
import org.junit.jupiter.api.Test;

class HttpCallsTest {

  @Test
  void anUndeclaredInterruptBecomesAnIoFailureAndKeepsTheFlag() {
    InterruptedException interrupt = new InterruptedException();

    assertThatThrownBy(() -> HttpCalls.execute(() -> {
      throw HttpCallsTest.<RuntimeException>undeclared(interrupt);
    })).isInstanceOf(InterruptedIOException.class).hasCause(interrupt);
    assertThat(Thread.interrupted()).isTrue();
  }

  @Test
  void otherFailuresPassThroughUnchanged() {
    IOException failure = new IOException("reset");

    assertThatThrownBy(() -> HttpCalls.execute(() -> {
      throw failure;
    })).isSameAs(failure);
    assertThat(Thread.currentThread().isInterrupted()).isFalse();
  }

  /** Throws a checked exception past the compiler, as Kotlin code does. */
  @SuppressWarnings("unchecked")
  private static <T extends Throwable> T undeclared(Throwable failure) throws T {
    throw (T) failure;
  }
}
