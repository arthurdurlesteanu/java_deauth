package com.wifiaudit;

/** Picks the right {@link PlatformTools} implementation for the running OS. */
public final class PlatformFactory {

    private PlatformFactory() {}

    public static PlatformTools create() {
        String os = System.getProperty("os.name", "").toLowerCase();
        if (os.contains("win"))                    return new WindowsTools();
        if (os.contains("mac") || os.contains("darwin")) return new MacTools();
        return new LinuxTools();
    }
}
