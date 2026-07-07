package com.wifiaudit;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Linux implementation — the full-featured one. Managed-mode AP scanning uses
 * {@code nmcli} (unprivileged) or {@code iw scan}; monitor mode, client-station
 * sniffing and deauth use the aircrack-ng suite.
 */
public class LinuxTools implements PlatformTools {

    private static final Pattern IW_IFACE = Pattern.compile("^\\s*Interface\\s+(\\S+)");

    @Override public String platformName() { return "Linux"; }

    @Override public boolean supportsMonitorMode() { return CommandRunner.available("airmon-ng"); }
    @Override public boolean supportsMonitorScan() { return CommandRunner.available("airodump-ng"); }
    @Override public boolean supportsDeauth()      { return CommandRunner.available("aireplay-ng"); }

    @Override
    public List<String> missingTools() {
        List<String> missing = new ArrayList<>();
        for (String t : List.of("iw", "airmon-ng", "airodump-ng", "aireplay-ng")) {
            if (!CommandRunner.available(t)) missing.add(t);
        }
        return missing;
    }

    @Override
    public List<String> listInterfaces() {
        Set<String> ifaces = new LinkedHashSet<>();
        try {
            for (String line : CommandRunner.run(List.of("iw", "dev")).stdout()) {
                Matcher m = IW_IFACE.matcher(line);
                if (m.find()) ifaces.add(m.group(1));
            }
        } catch (IOException | InterruptedException ignored) { restore(); }

        if (ifaces.isEmpty()) {
            try {
                for (String line : CommandRunner.run(List.of("airmon-ng")).stdout()) {
                    String[] cols = line.trim().split("\\s+");
                    if (cols.length >= 2 && cols[0].startsWith("phy")) ifaces.add(cols[1]);
                }
            } catch (IOException | InterruptedException ignored) { restore(); }
        }
        return new ArrayList<>(ifaces);
    }

    // ---- Managed-mode AP scan (nmcli preferred, iw fallback) ------------------

    @Override
    public ScanResult scan(String iface) throws IOException, InterruptedException {
        if (CommandRunner.available("nmcli")) return scanNmcli();
        return scanIw(iface);
    }

    private ScanResult scanNmcli() throws IOException, InterruptedException {
        // Terse output escapes ':' inside fields as '\:'.
        CommandRunner.Result r = CommandRunner.run(List.of(
                "nmcli", "-t", "-f", "BSSID,SSID,CHAN,SIGNAL,SECURITY", "dev", "wifi", "list"));
        List<AccessPoint> aps = new ArrayList<>();
        for (String line : r.stdout()) {
            if (line.isBlank()) continue;
            String[] f = line.split("(?<!\\\\):", -1); // split on unescaped ':'
            if (f.length < 5) continue;
            AccessPoint ap = new AccessPoint(f[0].replace("\\:", ":").strip());
            ap.essid = f[1].strip();
            ap.channel = f[2].strip();
            ap.power = PlatformTools.percentToDbm(parseInt(f[3]));
            ap.encryption = f[4].strip().isEmpty() ? "OPN" : f[4].strip();
            aps.add(ap);
        }
        return new ScanResult(aps, List.of());
    }

    private ScanResult scanIw(String iface) throws IOException, InterruptedException {
        CommandRunner.Result r = CommandRunner.run(List.of("iw", "dev", iface, "scan"));
        List<AccessPoint> aps = new ArrayList<>();
        AccessPoint cur = null;
        for (String raw : r.stdout()) {
            String line = raw.strip();
            if (line.startsWith("BSS ")) {
                String mac = line.substring(4).split("[ (]")[0];
                cur = new AccessPoint(mac);
                aps.add(cur);
            } else if (cur == null) {
                continue;
            } else if (line.startsWith("signal:")) {
                Matcher m = Pattern.compile("(-?\\d+(?:\\.\\d+)?)").matcher(line);
                if (m.find()) cur.power = (int) Double.parseDouble(m.group(1));
            } else if (line.startsWith("SSID:")) {
                cur.essid = line.substring(5).strip();
            } else if (line.startsWith("freq:")) {
                Matcher m = Pattern.compile("(\\d+)").matcher(line);
                if (m.find()) cur.channel = PlatformTools.freqToChannel(Integer.parseInt(m.group(1)));
            } else if (line.startsWith("RSN:")) {
                cur.encryption = "WPA2";
            } else if (line.startsWith("WPA:") && cur.encryption.isEmpty()) {
                cur.encryption = "WPA";
            }
        }
        return new ScanResult(aps, List.of());
    }

    // ---- Monitor mode + deauth (aircrack-ng) ----------------------------------

    @Override
    public String enableMonitor(String iface) throws IOException, InterruptedException {
        CommandRunner.Result r = CommandRunner.run(List.of("sudo", "airmon-ng", "start", iface));
        for (String line : r.stdout()) {
            Matcher m = Pattern.compile("monitor mode.*on \\[?(\\w+)").matcher(line);
            if (m.find()) return m.group(1);
        }
        String candidate = iface + "mon";
        return listInterfaces().contains(candidate) ? candidate : iface;
    }

    @Override
    public void disableMonitor(String monIface) throws IOException, InterruptedException {
        CommandRunner.run(List.of("sudo", "airmon-ng", "stop", monIface));
    }

    @Override
    public void setChannel(String monIface, String channel) throws IOException, InterruptedException {
        CommandRunner.run(List.of("sudo", "iw", "dev", monIface, "set", "channel", channel));
    }

    @Override
    public Process startMonitorScan(String monIface, String prefix, String channel,
                                    Consumer<String> onLine) throws IOException {
        List<String> cmd = new ArrayList<>(List.of(
                "sudo", "airodump-ng",
                "--write", prefix,
                "--output-format", "csv",
                "--write-interval", "1"));
        if (channel != null && !channel.isBlank()) {
            cmd.add("--channel");
            cmd.add(channel.strip());
        }
        cmd.add(monIface);
        return CommandRunner.stream(cmd, onLine);
    }

    @Override
    public Process deauth(String monIface, String bssid, String client, int count,
                          Consumer<String> onLine) throws IOException {
        List<String> cmd = new ArrayList<>(List.of(
                "sudo", "aireplay-ng",
                "--deauth", Integer.toString(count),
                "-a", bssid));
        if (client != null && !client.isBlank()) {
            cmd.add("-c");
            cmd.add(client.strip());
        }
        cmd.add(monIface);
        return CommandRunner.stream(cmd, onLine);
    }

    private static void restore() { if (Thread.interrupted()) Thread.currentThread().interrupt(); }

    private static int parseInt(String s) {
        try { return Integer.parseInt(s.strip()); } catch (NumberFormatException e) { return 0; }
    }
}
