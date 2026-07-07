package com.wifiaudit;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/** Backs the access-point JTable. */
public class ApTableModel extends AbstractTableModel {

    private static final String[] COLS =
            {"ESSID", "BSSID", "Ch", "Pwr", "Enc", "Beacons", "Clients"};

    private List<AccessPoint> rows = new ArrayList<>();

    public void setRows(List<AccessPoint> rows) {
        this.rows = rows;
        fireTableDataChanged();
    }

    public AccessPoint at(int row) {
        return (row >= 0 && row < rows.size()) ? rows.get(row) : null;
    }

    @Override public int getRowCount() { return rows.size(); }
    @Override public int getColumnCount() { return COLS.length; }
    @Override public String getColumnName(int c) { return COLS[c]; }

    @Override
    public Object getValueAt(int r, int c) {
        AccessPoint ap = rows.get(r);
        return switch (c) {
            case 0 -> {
                String name = (ap.essid == null || ap.essid.isBlank()) ? "<hidden>" : ap.essid;
                yield ap.connected ? "✔ " + name : name;
            }
            case 1 -> (ap.bssid == null || ap.bssid.isBlank()) ? "—" : ap.bssid;
            case 2 -> ap.channel;
            case 3 -> ap.power;
            case 4 -> ap.encryption;
            case 5 -> ap.beacons;
            case 6 -> ap.clients;
            default -> "";
        };
    }
}
