package com.wifiaudit;

/**
 * A client station (device) seen in the scan. Used to target directed deauth
 * frames at a specific client instead of broadcasting to the whole BSS.
 */
public class Station {
    public String mac;          // Client MAC address
    public String associatedAp; // BSSID the client is associated with, or "(not associated)"
    public int power;           // Signal level (dBm)
    public int packets;         // Frames seen from this client

    public Station(String mac) {
        this.mac = mac;
        this.associatedAp = "";
    }

    public String displayName() {
        return mac + "  -> " + associatedAp;
    }
}
