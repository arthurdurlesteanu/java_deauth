package com.wifiaudit;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/** Backs the client-station JTable. */
public class StationTableModel extends AbstractTableModel {

    private static final String[] COLS = {"Client MAC", "Associated AP", "Pwr", "Packets"};

    private List<Station> rows = new ArrayList<>();

    public void setRows(List<Station> rows) {
        this.rows = rows;
        fireTableDataChanged();
    }

    public Station at(int row) {
        return (row >= 0 && row < rows.size()) ? rows.get(row) : null;
    }

    @Override public int getRowCount() { return rows.size(); }
    @Override public int getColumnCount() { return COLS.length; }
    @Override public String getColumnName(int c) { return COLS[c]; }

    @Override
    public Object getValueAt(int r, int c) {
        Station s = rows.get(r);
        return switch (c) {
            case 0 -> s.mac;
            case 1 -> s.associatedAp;
            case 2 -> s.power;
            case 3 -> s.packets;
            default -> "";
        };
    }
}
