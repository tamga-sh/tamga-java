package sh.tamga.sdk.offline;

import java.util.Objects;

/**
 * Optional facts about the machine, copied onto the machine record the server creates. Unset
 * members are omitted from the request, never sent as {@code null}.
 *
 * <p>{@code memory} and {@code disk} are megabytes, as on the online API. The text members are
 * checked when the request is built, by the same rule the server applies (see {@link
 * OfflineActivator#createRequest}).
 */
public final class MachineInfo {

  private static final MachineInfo NONE = new MachineInfo(new Builder());

  private final String name;
  private final String hostname;
  private final String platform;
  private final Integer cores;
  private final Long memory;
  private final Long disk;

  private MachineInfo(Builder builder) {
    this.name = builder.name;
    this.hostname = builder.hostname;
    this.platform = builder.platform;
    this.cores = builder.cores;
    this.memory = builder.memory;
    this.disk = builder.disk;
  }

  /** No machine facts at all. */
  public static MachineInfo none() {
    return NONE;
  }

  /** A builder with every member unset. */
  public static Builder builder() {
    return new Builder();
  }

  /** The display name, or {@code null}. */
  public String name() {
    return name;
  }

  /** The host name, or {@code null}. */
  public String hostname() {
    return hostname;
  }

  /** The platform, for example {@code linux}, or {@code null}. */
  public String platform() {
    return platform;
  }

  /** The CPU core count, or {@code null}. */
  public Integer cores() {
    return cores;
  }

  /** The memory in megabytes, or {@code null}. */
  public Long memory() {
    return memory;
  }

  /** The disk in megabytes, or {@code null}. */
  public Long disk() {
    return disk;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (other == null || getClass() != other.getClass()) {
      return false;
    }
    MachineInfo that = (MachineInfo) other;
    return Objects.equals(name, that.name)
        && Objects.equals(hostname, that.hostname)
        && Objects.equals(platform, that.platform)
        && Objects.equals(cores, that.cores)
        && Objects.equals(memory, that.memory)
        && Objects.equals(disk, that.disk);
  }

  @Override
  public int hashCode() {
    return Objects.hash(name, hostname, platform, cores, memory, disk);
  }

  /** Builds a {@link MachineInfo}. */
  public static final class Builder {
    private String name;
    private String hostname;
    private String platform;
    private Integer cores;
    private Long memory;
    private Long disk;

    private Builder() {
    }

    /** Sets the display name. */
    public Builder name(String value) {
      this.name = value;
      return this;
    }

    /** Sets the host name. */
    public Builder hostname(String value) {
      this.hostname = value;
      return this;
    }

    /** Sets the platform. */
    public Builder platform(String value) {
      this.platform = value;
      return this;
    }

    /** Sets the CPU core count; must not be negative. */
    public Builder cores(Integer value) {
      this.cores = value;
      return this;
    }

    /** Sets the memory in megabytes; must not be negative. */
    public Builder memory(Long value) {
      this.memory = value;
      return this;
    }

    /** Sets the disk in megabytes; must not be negative. */
    public Builder disk(Long value) {
      this.disk = value;
      return this;
    }

    /** Builds the immutable value. */
    public MachineInfo build() {
      return new MachineInfo(this);
    }
  }
}
