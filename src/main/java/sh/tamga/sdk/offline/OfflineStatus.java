package sh.tamga.sdk.offline;

import java.util.Objects;
import java.util.OptionalLong;

/**
 * Where an {@link OfflineActivator} stands. Whether a deactivation receipt is still waiting to be
 * carried to the page is a separate question: {@link OfflineActivator#receiptOutstanding()}.
 */
public final class OfflineStatus {

  /** What the activator holds. */
  public enum State {
    /** Nothing requested, nothing installed. */
    NONE,
    /** A request waits for its bundle; see {@link OfflineStatus#pendingKind()}. */
    PENDING,
    /** A bundle is installed; see {@link OfflineStatus#expiry()}. */
    INSTALLED,
    /**
     * The bundle was handed back, nothing else is pending, and its receipt is still waiting to be
     * carried to the page. While a new request is also pending the state is {@link #PENDING}.
     */
    TOMBSTONED
  }

  private static final OfflineStatus NONE = new OfflineStatus(State.NONE, null, null);
  private static final OfflineStatus TOMBSTONED = new OfflineStatus(State.TOMBSTONED, null, null);

  private final State state;
  private final RequestKind pendingKind;
  private final Long expiry;

  private OfflineStatus(State state, RequestKind pendingKind, Long expiry) {
    this.state = state;
    this.pendingKind = pendingKind;
    this.expiry = expiry;
  }

  static OfflineStatus none() {
    return NONE;
  }

  static OfflineStatus tombstoned() {
    return TOMBSTONED;
  }

  static OfflineStatus pending(RequestKind kind) {
    return new OfflineStatus(State.PENDING, kind, null);
  }

  static OfflineStatus installed(Long expiry) {
    return new OfflineStatus(State.INSTALLED, null, expiry);
  }

  /** The state. */
  public State state() {
    return state;
  }

  /** The kind of the waiting request in {@link State#PENDING}, otherwise {@code null}. */
  public RequestKind pendingKind() {
    return pendingKind;
  }

  /**
   * The installed bundle's files' expiry in {@link State#INSTALLED}, Unix seconds; empty for files
   * that never expire and in every other state.
   */
  public OptionalLong expiry() {
    return expiry == null ? OptionalLong.empty() : OptionalLong.of(expiry);
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (other == null || getClass() != other.getClass()) {
      return false;
    }
    OfflineStatus that = (OfflineStatus) other;
    return Objects.equals(state, that.state)
        && Objects.equals(pendingKind, that.pendingKind)
        && Objects.equals(expiry, that.expiry);
  }

  @Override
  public int hashCode() {
    return Objects.hash(state, pendingKind, expiry);
  }

  @Override
  public String toString() {
    return "OfflineStatus{state=" + state + ", pendingKind=" + pendingKind + ", expiry=" + expiry
        + "}";
  }
}
