package com.wifiaudit;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * macOS implementation. Interfaces come from {@code networksetup}; scanning uses
 * {@code system_profiler SPAirPortDataType} (the legacy {@code airport -s} tool
 * was removed in recent macOS releases). Monitor mode and injection are not
 * available on macOS built-in drivers, so those capabilities stay off.
 *
 * Note: modern macOS may require Location Services permission for the running
 * terminal/app before it will list nearby networks; if the scan is empty, that
 * permission is the usual cause. BSSIDs are generally not exposed for scanned
 * (non-connected) networks, so the BSSID column may be blank.
 */
public class MacTools implements PlatformTools {

    @Override public String platformName() { return "macOS"; }

    @Override
    public List<String> missingTools() {
        return CommandRunner.available("system_profiler") ? List.of() : List.of("system_profiler");
    }

    @Override
    public List<String> listInterfaces() {
        List<String> ifaces = new ArrayList<>();
        try {
            String lastPort = "";
            for (String raw : CommandRunner.run(
                    List.of("networksetup", "-listallhardwareports")).stdout()) {
                String line = raw.strip();
                if (line.startsWith("Hardware Port:")) {
                    lastPort = valueAfterColon(line);
                } else if (line.startsWith("Device:")
                        && (lastPort.contains("Wi-Fi") || lastPort.contains("AirPort"))) {
                    ifaces.add(valueAfterColon(line));
                }
            }
        } catch (IOException | InterruptedException e) { restore(e); }
        if (ifaces.isEmpty()) ifaces.add("en0"); // sensible default on most Macs
        return ifaces;
    }

    @Override
    public ScanResult scan(String iface) throws IOException, InterruptedException {
        CommandRunner.Result r = CommandRunner.run(
                List.of("system_profiler", "SPAirPortDataType"));

        List<AccessPoint> aps = new ArrayList<>();
        AccessPoint cur = null;
        String pendingName = null;
        boolean inConnectedSection = false; // networks under "Current Network Information:"

        for (String raw : r.stdout()) {
            String line = raw.strip();
            if (line.isEmpty()) continue;

            if (line.endsWith(":")) { // a header (network name or a section)
                String name = line.substring(0, line.length() - 1).strip();
                if (name.equalsIgnoreCase("Current Network Information")) {
                    inConnectedSection = true;
                } else if (name.equalsIgnoreCase("Other Local Wi-Fi Networks")) {
                    inConnectedSection = false;
                } else if (!isSection(name)) {
                    pendingName = name;
                }
                continue;
            }

            int idx = line.indexOf(':');
            if (idx < 0) continue;
            String key = line.substring(0, idx).strip();
            String val = line.substring(idx + 1).strip();

            // First data key under a pending name materialises the AP.
            if (pendingName != null && (key.equals("Channel")
                    || key.equals("Security") || key.startsWith("Signal"))) {
                cur = new AccessPoint("");
                cur.essid = pendingName;
                cur.connected = inConnectedSection;
                aps.add(cur);
                pendingName = null;
            }
            if (cur == null) continue;

            switch (key) {
                case "Channel" -> cur.channel = firstInt(val);
                case "Security" -> cur.encryption = val;
                default -> {
                    if (key.startsWith("Signal")) cur.power = firstSignedInt(val);
                }
            }
        }

        // macOS hides SSIDs/BSSIDs from system_profiler. The connected network's
        // real name + BSSID can still be recovered via `wdutil info`, but that
        // needs root. Try it non-interactively (-n): if sudo isn't cached this
        // fails silently and we simply keep the redacted values.
        enrichConnectedFromWdutil(aps);
        return new ScanResult(aps, List.of());
    }

    /** Best-effort: fill the connected AP's real SSID/BSSID from `sudo -n wdutil info`. */
    private void enrichConnectedFromWdutil(List<AccessPoint> aps) {
        AccessPoint connected = aps.stream().filter(a -> a.connected).findFirst().orElse(null);
        if (connected == null) return;
        try {
            CommandRunner.Result r = CommandRunner.run(List.of("sudo", "-n", "wdutil", "info"));
            if (!r.ok()) return; // sudo not available without a password — skip quietly
            for (String raw : r.stdout()) {
                String line = raw.strip();
                int idx = line.indexOf(':');
                if (idx < 0) continue;
                String key = line.substring(0, idx).strip().toUpperCase();
                String val = line.substring(idx + 1).strip();
                if (val.isEmpty() || val.contains("redacted")) continue;
                switch (key) {
                    case "SSID"  -> connected.essid = val;
                    case "BSSID" -> connected.bssid = val.toUpperCase();
                    default -> { /* ignore */ }
                }
            }
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
        }
    }

    /** Section headers in system_profiler output that are NOT network names. */
    private static boolean isSection(String name) {
        String n = name.toLowerCase();
        return n.equals("wi-fi")
                || n.endsWith("interfaces")
                || n.endsWith("information")
                || n.endsWith("networks")
                || n.endsWith("versions")
                || n.matches("en\\d+")
                || n.matches("awdl\\d+");
    }

    private static String valueAfterColon(String line) {
        int i = line.indexOf(':');
        return i < 0 ? "" : line.substring(i + 1).strip();
    }

    private static String firstInt(String s) {
        Matcher m = Pattern.compile("(\\d+)").matcher(s);
        return m.find() ? m.group(1) : "";
    }

    private static int firstSignedInt(String s) {
        Matcher m = Pattern.compile("(-?\\d+)").matcher(s);
        return m.find() ? Integer.parseInt(m.group(1)) : 0;
    }

    private static void restore(Exception e) {
        if (e instanceof InterruptedException) Thread.currentThread().interrupt();
    }
}
