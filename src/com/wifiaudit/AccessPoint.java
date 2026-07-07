package com.wifiaudit;

/**
 * A single access point discovered during a scan. Mirrors the columns of the
 * airodump-ng CSV export so the table model can map straight across.
 */
public class AccessPoint {
    public String bssid;      // AP MAC address
    public String essid;      // Network name (may be blank / hidden)
    public String channel;    // Operating channel
    public int power;         // Signal level (dBm); higher (closer to 0) is stronger
    public String encryption; // WPA2, WPA3, WEP, OPN, ...
    public int beacons;       // Beacon frames seen
    public int dataPackets;   // Data frames seen
    public int clients;       // Associated stations counted for this AP
    public boolean connected; // True if this is the AP we're currently associated with (macOS)

    public AccessPoint(String bssid) {
        this.bssid = bssid;
        this.essid = "";
        this.channel = "";
        this.encryption = "";
    }

    public String displayName() {
        String name = (essid == null || essid.isBlank()) ? "<hidden>" : essid;
        return name + "  (" + bssid + ")";
    }
}
