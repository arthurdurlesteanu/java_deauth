package com.wifiaudit;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Parses the CSV that {@code airodump-ng --write <prefix> --output-format csv}
 * continuously rewrites. The file has two sections separated by a blank line:
 *
 * <pre>
 *   BSSID, First seen, Last seen, channel, Speed, Privacy, Cipher, Auth,
 *          Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
 *   &lt;blank line&gt;
 *   Station MAC, First seen, Last seen, Power, # packets, BSSID, Probed ESSIDs
 * </pre>
 *
 * The scan process holds the file open and truncates+rewrites it, so we just
 * re-read the whole (small) file on a timer.
 */
public final class AirodumpParser {

    private AirodumpParser() {}

    public static ScanResult parse(Path csv) throws IOException {
        List<String> lines = Files.readAllLines(csv);
        List<AccessPoint> aps = new ArrayList<>();
        List<Station> stations = new ArrayList<>();

        boolean inStations = false;
        for (String raw : lines) {
            String line = raw.strip();
            if (line.isEmpty()) continue;

            if (line.startsWith("BSSID,")) { inStations = false; continue; }        // AP header
            if (line.startsWith("Station MAC,")) { inStations = true; continue; }   // Station header

            String[] f = splitCsv(line);
            if (inStations) {
                Station s = parseStation(f);
                if (s != null) stations.add(s);
            } else {
                AccessPoint ap = parseAp(f);
                if (ap != null) aps.add(ap);
            }
        }

        // Count associated clients per AP for the table's "Clients" column.
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (Station s : stations) {
            if (s.associatedAp != null && s.associatedAp.contains(":")) {
                counts.merge(s.associatedAp, 1, Integer::sum);
            }
        }
        for (AccessPoint ap : aps) {
            ap.clients = counts.getOrDefault(ap.bssid, 0);
        }
        return new ScanResult(aps, stations);
    }

    private static AccessPoint parseAp(String[] f) {
        if (f.length < 14 || !f[0].contains(":")) return null;
        AccessPoint ap = new AccessPoint(f[0]);
        ap.channel    = f[3];
        ap.encryption = (f[5] + " " + safe(f, 6)).strip(); // Privacy + Cipher
        ap.power      = parseInt(f[8]);
        ap.beacons    = parseInt(f[9]);
        ap.essid      = safe(f, 13);
        return ap;
    }

    private static Station parseStation(String[] f) {
        if (f.length < 6 || !f[0].contains(":")) return null;
        Station s = new Station(f[0]);
        s.power        = parseInt(f[3]);
        s.packets      = parseInt(f[4]);
        s.associatedAp = f[5];
        return s;
    }

    /** airodump CSV is comma-separated with a space after each comma; no quoting. */
    private static String[] splitCsv(String line) {
        String[] parts = line.split(",", -1);
        for (int i = 0; i < parts.length; i++) parts[i] = parts[i].strip();
        return parts;
    }

    private static String safe(String[] arr, int i) {
        return (i < arr.length && arr[i] != null) ? arr[i] : "";
    }

    private static int parseInt(String s) {
        try { return Integer.parseInt(s.strip()); }
        catch (NumberFormatException e) { return 0; }
    }
}
