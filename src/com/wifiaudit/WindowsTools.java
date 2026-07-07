package com.wifiaudit;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Windows implementation. Scanning uses {@code netsh wlan}. Monitor mode and
 * injection are not available through the Windows native WLAN stack, so those
 * capabilities stay off — the UI disables the packet-sending panel accordingly.
 */
public class WindowsTools implements PlatformTools {

    private static final Pattern SSID_LINE  = Pattern.compile("^SSID \\d+\\s*:\\s*(.*)$");
    private static final Pattern BSSID_LINE = Pattern.compile("^BSSID \\d+\\s*:\\s*(.*)$");

    @Override public String platformName() { return "Windows"; }

    @Override
    public List<String> missingTools() {
        return CommandRunner.available("netsh") ? List.of() : List.of("netsh");
    }

    @Override
    public List<String> listInterfaces() {
        List<String> ifaces = new ArrayList<>();
        try {
            for (String raw : CommandRunner.run(
                    List.of("netsh", "wlan", "show", "interfaces")).stdout()) {
                String line = raw.strip();
                if (line.startsWith("Name")) {
                    ifaces.add(valueAfterColon(line));
                }
            }
        } catch (IOException | InterruptedException e) { restore(e); }
        return ifaces;
    }

    @Override
    public ScanResult scan(String iface) throws IOException, InterruptedException {
        CommandRunner.Result r = CommandRunner.run(
                List.of("netsh", "wlan", "show", "networks", "mode=bssid"));

        List<AccessPoint> aps = new ArrayList<>();
        String ssid = "", auth = "", enc = "";
        AccessPoint cur = null;

        for (String raw : r.stdout()) {
            String line = raw.strip();
            Matcher ms = SSID_LINE.matcher(line);
            Matcher mb = BSSID_LINE.matcher(line);

            if (ms.matches()) {
                ssid = ms.group(1).strip();
                auth = ""; enc = ""; cur = null;
            } else if (line.startsWith("Authentication")) {
                auth = valueAfterColon(line);
            } else if (line.startsWith("Encryption")) {
                enc = valueAfterColon(line);
            } else if (mb.matches()) {
                cur = new AccessPoint(mb.group(1).strip().toUpperCase());
                cur.essid = ssid;
                cur.encryption = (auth + " " + enc).strip();
                aps.add(cur);
            } else if (cur != null && line.startsWith("Signal")) {
                cur.power = PlatformTools.percentToDbm(firstInt(line));
            } else if (cur != null && line.startsWith("Channel")) {
                cur.channel = Integer.toString(firstInt(line));
            }
        }
        return new ScanResult(aps, List.of());
    }

    private static String valueAfterColon(String line) {
        int i = line.indexOf(':');
        return i < 0 ? "" : line.substring(i + 1).strip();
    }

    private static int firstInt(String s) {
        Matcher m = Pattern.compile("(\\d+)").matcher(s);
        return m.find() ? Integer.parseInt(m.group(1)) : 0;
    }

    private static void restore(Exception e) {
        if (e instanceof InterruptedException) Thread.currentThread().interrupt();
    }
}
