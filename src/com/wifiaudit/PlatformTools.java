package com.wifiaudit;

import java.io.IOException;
import java.util.List;
import java.util.function.Consumer;

/**
 * Platform abstraction over the OS-native WiFi tooling. Each OS implements the
 * parts it can actually do:
 *
 * <ul>
 *   <li><b>Scanning / listing networks</b> — supported everywhere via native
 *       tools (netsh / system_profiler / nmcli|iw).</li>
 *   <li><b>Monitor mode, client-station sniffing, deauth injection</b> — only
 *       Linux + aircrack-ng. Windows and macOS built-in drivers do not expose
 *       monitor mode or raw 802.11 injection, so those operations are reported
 *       as unsupported rather than faked.</li>
 * </ul>
 */
public interface PlatformTools {

    String platformName();

    /** Wireless interfaces the user can pick. */
    List<String> listInterfaces();

    /** Tools this platform expects but couldn't find on PATH (for warnings). */
    List<String> missingTools();

    /**
     * One-shot managed-mode scan for access points. Works on every platform.
     * The returned {@link ScanResult#stations()} is usually empty here — client
     * stations can only be seen in monitor mode (see {@link #startMonitorScan}).
     */
    ScanResult scan(String iface) throws IOException, InterruptedException;

    // ----- Capabilities (default: unsupported) ---------------------------------

    default boolean supportsMonitorMode() { return false; }
    default boolean supportsMonitorScan() { return false; }
    default boolean supportsDeauth()      { return false; }

    // ----- Monitor-mode / injection operations (Linux only) --------------------

    default String enableMonitor(String iface) throws IOException, InterruptedException {
        throw new UnsupportedOperationException(unsupported("monitor mode"));
    }

    default void disableMonitor(String monIface) throws IOException, InterruptedException {
        throw new UnsupportedOperationException(unsupported("monitor mode"));
    }

    default void setChannel(String monIface, String channel) throws IOException, InterruptedException {
        throw new UnsupportedOperationException(unsupported("channel locking"));
    }

    /** Continuous monitor-mode scan (airodump-ng) that also lists client stations. */
    default Process startMonitorScan(String monIface, String prefix, String channel,
                                     Consumer<String> onLine) throws IOException {
        throw new UnsupportedOperationException(unsupported("monitor-mode scanning"));
    }

    /** Send deauthentication frames. */
    default Process deauth(String monIface, String bssid, String client, int count,
                           Consumer<String> onLine) throws IOException {
        throw new UnsupportedOperationException(unsupported("deauthentication"));
    }

    private static String unsupported(String feature) {
        return feature + " is only available on Linux with the aircrack-ng suite "
                + "and a monitor-mode-capable adapter.";
    }

    // ----- Shared helpers ------------------------------------------------------

    /** Rough conversion of a 0-100% signal quality to an approximate dBm value. */
    static int percentToDbm(int percent) {
        return (percent / 2) - 100;
    }

    /** 802.11 centre frequency (MHz) -> channel number, best-effort. */
    static String freqToChannel(int mhz) {
        if (mhz == 2484) return "14";
        if (mhz >= 2412 && mhz <= 2472) return Integer.toString((mhz - 2407) / 5);
        if (mhz >= 5000 && mhz < 5900)  return Integer.toString((mhz - 5000) / 5);
        if (mhz >= 5955)                return Integer.toString((mhz - 5950) / 5); // 6 GHz
        return "";
    }
}
