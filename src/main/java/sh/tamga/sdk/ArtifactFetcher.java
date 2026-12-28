package sh.tamga.sdk;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import okhttp3.Authenticator;
import okhttp3.CookieJar;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okio.ByteString;
import sh.tamga.sdk.error.TamgaArtifactIntegrityException;
import sh.tamga.sdk.error.TamgaArtifactIntegrityException.Failure;
import sh.tamga.sdk.error.TamgaTransportException;
import sh.tamga.sdk.model.Artifact;
import sh.tamga.sdk.model.ArtifactDownload;

/** Streams an artifact's bytes from object storage and checks them against the published values. */
final class ArtifactFetcher {

  private static final int BUFFER_BYTES = 64 * 1024;
  private static final Pattern HEX = Pattern.compile("[0-9a-fA-F]*");

  private final OkHttpClient client;

  ArtifactFetcher(OkHttpClient apiClient) {
    OkHttpClient.Builder builder = apiClient.newBuilder();
    // The presigned URL is the whole authorisation, so nothing the API client was configured to
    // attach (interceptors, cookies, an authenticator) may travel to the storage host. Proxy,
    // TLS and connection pool are kept.
    builder.interceptors().clear();
    builder.networkInterceptors().clear();
    this.client = builder
        .cookieJar(CookieJar.NO_COOKIES)
        .authenticator(Authenticator.NONE)
        .cache(null)
        // A whole-call deadline would cut off any large download; the idle read timeout stays.
        .callTimeout(0, TimeUnit.MILLISECONDS)
        // A redirect from the storage host is an error, not somewhere else to fetch from.
        .followRedirects(false)
        .followSslRedirects(false)
        .build();
  }

  private static Digest digestOf(Artifact artifact) {
    String checksum = artifact.checksum();
    if (checksum == null || checksum.isEmpty()) {
      throw new TamgaArtifactIntegrityException(Failure.MISSING_CHECKSUM, artifact.id(),
          "The artifact publishes no checksum, so it cannot be verified.");
    }
    byte[] expected = decode(checksum);
    String algorithm = null;
    if (expected != null && expected.length == 32) {
      algorithm = "SHA-256";
    } else if (expected != null && expected.length == 48) {
      algorithm = "SHA-384";
    } else if (expected != null && expected.length == 64) {
      algorithm = "SHA-512";
    }
    if (algorithm == null) {
      throw new TamgaArtifactIntegrityException(Failure.UNSUPPORTED_CHECKSUM, artifact.id(),
          "The artifact's checksum is not a SHA-256, SHA-384 or SHA-512 digest.");
    }
    try {
      return new Digest(MessageDigest.getInstance(algorithm), expected);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(algorithm + " is not available", e);
    }
  }

  /** Read the way the server reads it: hex when every character is a hex digit, else base64. */
  private static byte[] decode(String checksum) {
    String unpadded = checksum.replaceAll("=+$", "");
    if (HEX.matcher(unpadded).matches()) {
      return checksum.length() % 2 == 0 && unpadded.equals(checksum)
          ? ByteString.decodeHex(checksum).toByteArray() : null;
    }
    try {
      return Base64.getDecoder().decode(checksum);
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  ArtifactDownload toStream(Artifact artifact, OutputStream destination) {
    Digest digest = digestOf(artifact);
    return fetch(artifact, digest, destination);
  }

  ArtifactDownload toFile(Artifact artifact, Path target) {
    Digest digest = digestOf(artifact);
    Path absolute = target.toAbsolutePath();
    Path temp = absolute.resolveSibling(".tamga-download-" + UUID.randomUUID() + ".tmp");
    boolean moved = false;
    try {
      ArtifactDownload result;
      try (FileChannel channel = FileChannel.open(temp, StandardOpenOption.CREATE_NEW,
          StandardOpenOption.WRITE)) {
        result = fetch(artifact, digest, Channels.newOutputStream(channel));
        // On disk before the rename, so a crash cannot leave the target name on an empty file.
        channel.force(true);
      }
      move(temp, absolute);
      moved = true;
      return result;
    } catch (IOException e) {
      throw new UncheckedIOException("Writing the artifact to " + absolute + " failed.", e);
    } finally {
      if (!moved) {
        deleteQuietly(temp);
      }
    }
  }

  private static void move(Path from, Path to) throws IOException {
    try {
      Files.move(from, to, StandardCopyOption.ATOMIC_MOVE);
    } catch (AtomicMoveNotSupportedException e) {
      Files.move(from, to, StandardCopyOption.REPLACE_EXISTING);
    }
  }

  private static void deleteQuietly(Path path) {
    try {
      Files.deleteIfExists(path);
    } catch (IOException e) {
      // The download's own failure is what the caller must see; a leftover temp file is harmless.
      path.toFile().deleteOnExit();
    }
  }

  private ArtifactDownload fetch(Artifact artifact, Digest digest, OutputStream destination) {
    Request request = new Request.Builder()
        .url(artifact.redirectUrl())
        // Transparent decompression would check other bytes than the ones that were uploaded.
        .header("Accept-Encoding", "identity")
        .build();
    try (Response response = HttpCalls.execute(client.newCall(request)::execute)) {
      if (!response.isSuccessful()) {
        // The URL is never quoted: its query string is a credential.
        throw new TamgaTransportException(
            "Object storage refused the artifact download with HTTP " + response.code() + ".");
      }
      return copy(artifact, digest, response.body().byteStream(), destination);
    } catch (IOException e) {
      throw new TamgaTransportException("The artifact download failed.", e);
    }
  }

  private static ArtifactDownload copy(Artifact artifact, Digest digest, InputStream source,
      OutputStream destination) throws IOException {
    Long expectedSize = artifact.filesize();
    byte[] buffer = new byte[BUFFER_BYTES];
    long total = 0;
    int read = source.read(buffer);
    while (read >= 0) {
      total += read;
      if (expectedSize != null && total > expectedSize) {
        throw sizeMismatch(artifact, "is longer than");
      }
      digest.message.update(buffer, 0, read);
      try {
        destination.write(buffer, 0, read);
      } catch (IOException e) {
        throw new UncheckedIOException("Writing the downloaded artifact failed.", e);
      }
      read = source.read(buffer);
    }
    if (expectedSize != null && total != expectedSize) {
      throw sizeMismatch(artifact, "is shorter than");
    }
    if (!MessageDigest.isEqual(digest.message.digest(), digest.expected)) {
      throw new TamgaArtifactIntegrityException(Failure.CHECKSUM_MISMATCH, artifact.id(),
          "The downloaded bytes do not match the artifact's checksum.");
    }
    return new ArtifactDownload(artifact, total, true);
  }

  private static TamgaArtifactIntegrityException sizeMismatch(Artifact artifact, String how) {
    return new TamgaArtifactIntegrityException(Failure.SIZE_MISMATCH, artifact.id(),
        "The download " + how + " the " + artifact.filesize() + " bytes the artifact publishes.");
  }

  private static final class Digest {
    private final MessageDigest message;
    private final byte[] expected;

    private Digest(MessageDigest message, byte[] expected) {
      this.message = message;
      this.expected = expected;
    }
  }
}
