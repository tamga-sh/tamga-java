package sh.tamga.sdk.offline;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * A request ready to be carried to the offline activation page: the {@code tor1.} text (shown as a
 * QR code or pasted), the {@code .req} file and, when the activator has a page base URL, the page
 * URL.
 *
 * <p>The request carries no secret -- the licence key is typed on the page -- but it does name the
 * fingerprint, so treat it like any identifier of the machine.
 */
public final class OfflineRequest {

  private final RequestKind kind;
  private final String text;
  private final String fileName;
  private final String url;
  private final String nonce;
  private final String digest;

  OfflineRequest(RequestKind kind, String text, String fileName, String url, String nonce,
      String digest) {
    this.kind = kind;
    this.text = text;
    this.fileName = fileName;
    this.url = url;
    this.nonce = nonce;
    this.digest = digest;
  }

  /** What it asks for. */
  public RequestKind kind() {
    return kind;
  }

  /** The {@code tor1.} text, at most 1536 bytes, exactly as the server will hash it. */
  public String text() {
    return text;
  }

  /**
   * The suggested {@code .req} file name: {@code tamga-<kind>-<8 hex of SHA-256(fingerprint)>.req}.
   */
  public String fileName() {
    return fileName;
  }

  /** The {@code .req} file: the text plus one {@code \n}. A fresh copy on every call. */
  public byte[] fileBytes() {
    return (text + "\n").getBytes(StandardCharsets.US_ASCII);
  }

  /**
   * {@code <page_base_url>/<account_id>/activate#r=<text>}, or {@code null} when the activator was
   * given no page base URL. The request travels in the fragment, so no server, proxy or {@code
   * Referer} header ever sees it.
   */
  public String url() {
    return url;
  }

  /** The request's nonce, base64url without padding. */
  public String nonce() {
    return nonce;
  }

  /** Lower-case hex SHA-256 of {@link #text()}. */
  public String digest() {
    return digest;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (other == null || getClass() != other.getClass()) {
      return false;
    }
    OfflineRequest that = (OfflineRequest) other;
    return Objects.equals(kind, that.kind)
        && Objects.equals(text, that.text)
        && Objects.equals(fileName, that.fileName)
        && Objects.equals(url, that.url)
        && Objects.equals(nonce, that.nonce)
        && Objects.equals(digest, that.digest);
  }

  @Override
  public int hashCode() {
    return Objects.hash(kind, text, fileName, url, nonce, digest);
  }

  @Override
  public String toString() {
    return "OfflineRequest{kind=" + kind.wireName() + ", fileName=" + fileName + ", digest="
        + digest + ", textLength=" + text.length() + "}";
  }
}
