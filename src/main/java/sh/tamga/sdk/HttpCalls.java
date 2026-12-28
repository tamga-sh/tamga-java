package sh.tamga.sdk;

import java.io.IOException;
import java.io.InterruptedIOException;
import okhttp3.Response;

/** Runs an OkHttp call so that an interrupt surfaces as the {@link IOException} it is. */
final class HttpCalls {

  /** {@code okhttp3.Call::execute}. */
  interface Exchange {
    Response run() throws IOException;
  }

  private HttpCalls() {
  }

  static Response execute(Exchange exchange) throws IOException {
    try {
      return exchange.run();
    } catch (Exception e) {
      // OkHttp is Kotlin: waiting for a connection it throws the checked InterruptedException
      // without declaring it, which would pass every IOException and RuntimeException handler.
      if (e instanceof InterruptedException) {
        Thread.currentThread().interrupt();
        InterruptedIOException interrupted = new InterruptedIOException("Interrupted.");
        interrupted.initCause(e);
        throw interrupted;
      }
      throw e;
    }
  }
}
