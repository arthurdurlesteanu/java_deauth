package com.wifiaudit;

import javax.swing.*;
import javax.swing.border.TitledBorder;
import java.awt.*;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * WiFi Audit — a cross-platform Swing front-end for wireless auditing.
 *
 * Access-point scanning works on Windows, macOS and Linux via each OS's native
 * tools. Monitor mode, client-station enumeration and deauthentication require
 * Linux + aircrack-ng + a monitor-capable adapter; on other platforms those
 * controls are disabled and explain why.
 *
 * Layout:
 *   Top    : interface selection + monitor mode + platform status
 *   Center : left  = scan controls, AP table, station table
 *            right = packet (deauth) sending panel
 *   Bottom : live console
 */
public class WifiAuditApp extends JFrame {

    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final int NATIVE_SCAN_INTERVAL_MS = 5000;

    private final PlatformTools tools = PlatformFactory.create();

    // --- Interface / monitor state ---
    private final JComboBox<String> ifaceBox = new JComboBox<>();
    private final JButton refreshBtn = new JButton("Refresh");
    private final JToggleButton monitorBtn = new JToggleButton("Enable Monitor Mode");
    private final JLabel monIfaceLabel = new JLabel("mon: (none)");
    private String monitorIface = null;

    // --- Scan state ---
    private final ApTableModel apModel = new ApTableModel();
    private final StationTableModel staModel = new StationTableModel();
    private final JTable apTable = new JTable(apModel);
    private final JTable staTable = new JTable(staModel);
    private final JToggleButton scanBtn = new JToggleButton("Start Scan");
    private Process scanProcess;      // monitor-mode airodump (Linux)
    private Path scanPrefix;
    private Timer scanTimer;          // polls CSV (monitor) or re-runs native scan
    private boolean nativeScanBusy;   // guards overlapping native scans
    private boolean redactionHintShown;

    // --- Deauth (packet sending) state ---
    private final JTextField targetBssid = new JTextField(17);
    private final JTextField targetChannel = new JTextField(4);
    private final JTextField targetClient = new JTextField(17);
    private final JSpinner packetCount =
            new JSpinner(new SpinnerNumberModel(10, 0, 100000, 1));
    private final JToggleButton deauthBtn = new JToggleButton("Send Deauth Packets");
    private Process deauthProcess;

    // --- Console ---
    private final JTextArea console = new JTextArea(10, 80);

    public WifiAuditApp() {
        super("WiFi Audit — " + PlatformFactory.create().platformName()
                + " (authorized testing only)");
        setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        setLayout(new BorderLayout(8, 8));

        add(buildTopBar(), BorderLayout.NORTH);
        add(buildCenter(), BorderLayout.CENTER);
        add(buildConsole(), BorderLayout.SOUTH);

        wireActions();
        applyCapabilities();
        checkToolAvailability();
        refreshInterfaces();

        setPreferredSize(new Dimension(1100, 760));
        pack();
        setLocationRelativeTo(null);

        addWindowListener(new java.awt.event.WindowAdapter() {
            @Override public void windowClosing(java.awt.event.WindowEvent e) { shutdown(); }
        });
    }

    // ---------------------------------------------------------------- UI build

    private JPanel buildTopBar() {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        p.setBorder(new TitledBorder("1. Network Device"));
        p.add(new JLabel("Interface:"));
        ifaceBox.setPreferredSize(new Dimension(160, 26));
        p.add(ifaceBox);
        p.add(refreshBtn);
        p.add(Box.createHorizontalStrut(16));
        p.add(monitorBtn);
        p.add(monIfaceLabel);
        return p;
    }

    private JComponent buildCenter() {
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                buildScanPanel(), buildDeauthPanel());
        split.setResizeWeight(0.62);
        return split;
    }

    private JComponent buildScanPanel() {
        JPanel panel = new JPanel(new BorderLayout(6, 6));
        panel.setBorder(new TitledBorder("2. Scan & Select Networks"));

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        controls.add(scanBtn);
        controls.add(new JLabel("(auto-refreshes while running)"));
        panel.add(controls, BorderLayout.NORTH);

        apTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        apTable.setAutoResizeMode(JTable.AUTO_RESIZE_ALL_COLUMNS);
        staTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);

        JScrollPane apScroll = new JScrollPane(apTable);
        apScroll.setBorder(new TitledBorder("Access Points"));
        JScrollPane staScroll = new JScrollPane(staTable);
        staScroll.setBorder(new TitledBorder("Client Stations (monitor mode only)"));

        JSplitPane tables = new JSplitPane(JSplitPane.VERTICAL_SPLIT, apScroll, staScroll);
        tables.setResizeWeight(0.6);
        panel.add(tables, BorderLayout.CENTER);
        return panel;
    }

    private JComponent buildDeauthPanel() {
        JPanel panel = new JPanel();
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
        panel.setBorder(new TitledBorder("3. Send Packets (Deauthentication)"));

        panel.add(field("Target BSSID (AP):", targetBssid, "Select an AP row to auto-fill"));
        panel.add(field("Channel:", targetChannel, "Locked before the attack"));
        panel.add(field("Client MAC (optional):", targetClient,
                "Blank = broadcast; select a station row to fill"));
        panel.add(countRow());

        deauthBtn.setAlignmentX(Component.LEFT_ALIGNMENT);
        deauthBtn.setBackground(new Color(0xB3, 0x1E, 0x1E));
        deauthBtn.setForeground(Color.WHITE);
        deauthBtn.setFont(deauthBtn.getFont().deriveFont(Font.BOLD, 14f));
        panel.add(Box.createVerticalStrut(10));
        panel.add(deauthBtn);

        JTextArea note = new JTextArea(
                "count = 0 means a continuous stream until you press Stop.\n" +
                "Deauth frames forcibly disconnect clients from the target AP.\n" +
                "Only run this against networks you own or are explicitly\n" +
                "authorized in writing to test. It is a disruptive (DoS) action.");
        note.setEditable(false);
        note.setOpaque(false);
        note.setFont(note.getFont().deriveFont(Font.ITALIC, 11f));
        note.setAlignmentX(Component.LEFT_ALIGNMENT);
        panel.add(Box.createVerticalStrut(12));
        panel.add(note);
        panel.add(Box.createVerticalGlue());
        return panel;
    }

    private JComponent field(String label, JTextField tf, String hint) {
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        row.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel l = new JLabel(label);
        l.setPreferredSize(new Dimension(150, 24));
        row.add(l);
        row.add(tf);
        JLabel h = new JLabel(hint);
        h.setFont(h.getFont().deriveFont(Font.ITALIC, 10f));
        h.setForeground(Color.GRAY);
        row.add(h);
        return row;
    }

    private JComponent countRow() {
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        row.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel l = new JLabel("Packet count:");
        l.setPreferredSize(new Dimension(150, 24));
        row.add(l);
        packetCount.setPreferredSize(new Dimension(90, 24));
        row.add(packetCount);
        return row;
    }

    private JComponent buildConsole() {
        console.setEditable(false);
        console.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        console.setBackground(new Color(0x12, 0x12, 0x12));
        console.setForeground(new Color(0x33, 0xFF, 0x66));
        JScrollPane sp = new JScrollPane(console);
        sp.setBorder(new TitledBorder("Console"));
        sp.setPreferredSize(new Dimension(1100, 200));
        return sp;
    }

    /** Enable/disable controls based on what the current OS actually supports. */
    private void applyCapabilities() {
        boolean monitor = tools.supportsMonitorMode();
        boolean deauth = tools.supportsDeauth();

        monitorBtn.setEnabled(monitor);
        if (!monitor) {
            monitorBtn.setText("Monitor Mode (Linux only)");
            monitorBtn.setToolTipText("Monitor mode requires Linux + aircrack-ng.");
        }

        for (JComponent c : List.of(targetBssid, targetChannel, targetClient,
                packetCount, deauthBtn)) {
            c.setEnabled(deauth);
        }
        if (!deauth) {
            deauthBtn.setText("Deauth unavailable on " + tools.platformName());
            deauthBtn.setToolTipText("Packet injection requires Linux + aircrack-ng "
                    + "and a monitor-capable adapter.");
        }
    }

    // ---------------------------------------------------------------- actions

    private void wireActions() {
        refreshBtn.addActionListener(e -> refreshInterfaces());
        monitorBtn.addActionListener(e -> toggleMonitor());
        scanBtn.addActionListener(e -> toggleScan());
        deauthBtn.addActionListener(e -> toggleDeauth());

        apTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            AccessPoint ap = apModel.at(apTable.getSelectedRow());
            if (ap != null) {
                targetBssid.setText(ap.bssid);
                targetChannel.setText(ap.channel);
            }
        });
        staTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            Station s = staModel.at(staTable.getSelectedRow());
            if (s != null) targetClient.setText(s.mac);
        });
    }

    private void refreshInterfaces() {
        new SwingWorker<List<String>, Void>() {
            @Override protected List<String> doInBackground() { return tools.listInterfaces(); }
            @Override protected void done() {
                try {
                    ifaceBox.removeAllItems();
                    List<String> ifaces = get();
                    for (String i : ifaces) ifaceBox.addItem(i);
                    log(ifaces.isEmpty()
                            ? "No wireless interfaces found."
                            : "Interfaces: " + String.join(", ", ifaces));
                } catch (Exception ex) {
                    log("Interface discovery failed: " + ex.getMessage());
                }
            }
        }.execute();
    }

    private void toggleMonitor() {
        String iface = (String) ifaceBox.getSelectedItem();
        if (iface == null) {
            monitorBtn.setSelected(false);
            warn("Select a network interface first.");
            return;
        }
        if (monitorBtn.isSelected()) {
            monitorBtn.setText("Enabling...");
            monitorBtn.setEnabled(false);
            new SwingWorker<String, Void>() {
                @Override protected String doInBackground() throws Exception {
                    log("$ sudo airmon-ng start " + iface);
                    return tools.enableMonitor(iface);
                }
                @Override protected void done() {
                    monitorBtn.setEnabled(true);
                    try {
                        monitorIface = get();
                        monIfaceLabel.setText("mon: " + monitorIface);
                        monitorBtn.setText("Disable Monitor Mode");
                        log("Monitor mode active on " + monitorIface);
                    } catch (Exception ex) {
                        monitorBtn.setSelected(false);
                        monitorBtn.setText("Enable Monitor Mode");
                        log("Failed to enable monitor mode: " + rootMsg(ex));
                    }
                }
            }.execute();
        } else {
            final String mon = monitorIface;
            new SwingWorker<Void, Void>() {
                @Override protected Void doInBackground() throws Exception {
                    if (mon != null) {
                        log("$ sudo airmon-ng stop " + mon);
                        tools.disableMonitor(mon);
                    }
                    return null;
                }
                @Override protected void done() {
                    monitorIface = null;
                    monIfaceLabel.setText("mon: (none)");
                    monitorBtn.setText("Enable Monitor Mode");
                    log("Monitor mode disabled.");
                }
            }.execute();
        }
    }

    private void toggleScan() {
        if (scanBtn.isSelected()) {
            startScan();
        } else {
            stopScan();
        }
    }

    private void startScan() {
        // Prefer a monitor-mode airodump scan when available (also lists clients).
        if (tools.supportsMonitorScan() && monitorIface != null) {
            startMonitorScan();
        } else {
            startNativeScan();
        }
        scanBtn.setText("Stop Scan");
    }

    private void startMonitorScan() {
        try {
            scanPrefix = Files.createTempFile("wifiaudit-scan-", "");
            Files.deleteIfExists(scanPrefix);
            log("$ sudo airodump-ng --write " + scanPrefix + " " + monitorIface);
            scanProcess = tools.startMonitorScan(
                    monitorIface, scanPrefix.toString(), null, this::log);
            Path csv = Path.of(scanPrefix + "-01.csv");
            scanTimer = new Timer(1000, e -> refreshFromCsv(csv));
            scanTimer.start();
        } catch (IOException ex) {
            scanBtn.setSelected(false);
            scanBtn.setText("Start Scan");
            log("Monitor scan failed to start: " + ex.getMessage());
        }
    }

    private void startNativeScan() {
        String iface = (String) ifaceBox.getSelectedItem();
        if (iface == null) {
            scanBtn.setSelected(false);
            warn("Select a network interface first.");
            return;
        }
        staModel.setRows(List.of()); // client stations need monitor mode
        log("Scanning access points on " + iface + " (" + tools.platformName() + ")...");
        runNativeScanOnce(iface);
        scanTimer = new Timer(NATIVE_SCAN_INTERVAL_MS, e -> runNativeScanOnce(iface));
        scanTimer.start();
    }

    private void runNativeScanOnce(String iface) {
        if (nativeScanBusy) return;
        nativeScanBusy = true;
        new SwingWorker<ScanResult, Void>() {
            @Override protected ScanResult doInBackground() throws Exception {
                return tools.scan(iface);
            }
            @Override protected void done() {
                nativeScanBusy = false;
                try {
                    ScanResult res = get();
                    apModel.setRows(res.accessPoints());
                    if (res.accessPoints().isEmpty()) {
                        log("Scan returned no networks (check adapter / Location "
                                + "permission on macOS).");
                    } else {
                        maybeWarnRedaction(res.accessPoints());
                    }
                } catch (Exception ex) {
                    log("Scan failed: " + rootMsg(ex));
                }
            }
        }.execute();
    }

    /** macOS blanks SSID/BSSID unless the terminal has Location permission. Explain once. */
    private void maybeWarnRedaction(List<AccessPoint> aps) {
        if (redactionHintShown) return;
        boolean redacted = aps.stream().anyMatch(a -> a.essid != null && a.essid.contains("redacted"));
        if (!redacted) return;
        redactionHintShown = true;
        log("Network names show as <redacted>. macOS hides SSIDs/BSSIDs unless the app");
        log("  running this scan has Location access. To reveal them, enable Location for");
        log("  your terminal: System Settings > Privacy & Security > Location Services >");
        log("  (your terminal app), then rescan. BSSIDs of nearby APs are not exposed by");
        log("  macOS at all; only the connected AP's BSSID (via sudo wdutil) is available.");
    }

    private void refreshFromCsv(Path csv) {
        if (!Files.exists(csv)) return;
        try {
            ScanResult res = AirodumpParser.parse(csv);
            apModel.setRows(res.accessPoints());
            staModel.setRows(res.stations());
        } catch (IOException ignored) {
            // CSV mid-rewrite; retry next tick.
        }
    }

    private void stopScan() {
        if (scanTimer != null) { scanTimer.stop(); scanTimer = null; }
        if (scanProcess != null) { scanProcess.destroy(); scanProcess = null; }
        scanBtn.setText("Start Scan");
        log("Scan stopped.");
    }

    private void toggleDeauth() {
        if (deauthBtn.isSelected()) startDeauth();
        else stopDeauth();
    }

    private void startDeauth() {
        if (!tools.supportsDeauth()) { deauthBtn.setSelected(false); return; }
        if (monitorIface == null) {
            deauthBtn.setSelected(false);
            warn("Enable monitor mode first (step 1).");
            return;
        }
        String bssid = targetBssid.getText().strip();
        if (!isMac(bssid)) {
            deauthBtn.setSelected(false);
            warn("Enter a valid target BSSID (select an AP row).");
            return;
        }
        int count = (Integer) packetCount.getValue();
        String client = targetClient.getText().strip();
        String channel = targetChannel.getText().strip();

        if (!confirmAuthorized(bssid, count)) {
            deauthBtn.setSelected(false);
            return;
        }

        deauthBtn.setText("Stop");
        new SwingWorker<Void, Void>() {
            @Override protected Void doInBackground() throws Exception {
                if (!channel.isBlank()) {
                    log("$ sudo iw dev " + monitorIface + " set channel " + channel);
                    tools.setChannel(monitorIface, channel);
                }
                StringBuilder c = new StringBuilder("$ sudo aireplay-ng --deauth ")
                        .append(count).append(" -a ").append(bssid);
                if (!client.isBlank()) c.append(" -c ").append(client);
                c.append(" ").append(monitorIface);
                log(c.toString());
                deauthProcess = tools.deauth(
                        monitorIface, bssid, client, count, WifiAuditApp.this::log);
                if (count > 0) deauthProcess.waitFor(); // finite burst
                return null;
            }
            @Override protected void done() {
                if (count > 0) {
                    deauthBtn.setSelected(false);
                    deauthBtn.setText("Send Deauth Packets");
                    log("Deauth burst complete.");
                }
            }
        }.execute();
    }

    private void stopDeauth() {
        if (deauthProcess != null) { deauthProcess.destroy(); deauthProcess = null; }
        deauthBtn.setText("Send Deauth Packets");
        log("Deauth stopped.");
    }

    // ---------------------------------------------------------------- helpers

    private boolean confirmAuthorized(String bssid, int count) {
        String msg = "You are about to send " + (count == 0 ? "a CONTINUOUS stream of" : count)
                + " deauthentication frames to:\n\n    " + bssid + "\n\n"
                + "This forcibly disconnects clients and is a disruptive action.\n"
                + "Confirm you OWN this network or have WRITTEN authorization to test it.";
        int r = JOptionPane.showConfirmDialog(this, msg, "Confirm authorized test",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
        return r == JOptionPane.OK_OPTION;
    }

    private void checkToolAvailability() {
        log("Platform: " + tools.platformName());
        List<String> missing = tools.missingTools();
        if (!missing.isEmpty()) {
            log("Missing tools on PATH: " + String.join(", ", missing));
        }
        if (!tools.supportsDeauth()) {
            log("Note: monitor mode & deauth are Linux + aircrack-ng only; "
                    + "scanning is available on this platform.");
        }
    }

    private static boolean isMac(String s) {
        return s != null && s.matches("(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}");
    }

    private void warn(String m) {
        JOptionPane.showMessageDialog(this, m, "WiFi Audit", JOptionPane.WARNING_MESSAGE);
    }

    private static String rootMsg(Exception ex) {
        Throwable t = ex;
        while (t.getCause() != null) t = t.getCause();
        return t.getMessage() == null ? t.toString() : t.getMessage();
    }

    public void log(String line) {
        SwingUtilities.invokeLater(() -> {
            console.append("[" + LocalTime.now().format(TS) + "] " + line + "\n");
            console.setCaretPosition(console.getDocument().getLength());
        });
    }

    private void shutdown() {
        stopDeauth();
        stopScan();
        if (monitorIface != null) {
            try { tools.disableMonitor(monitorIface); } catch (Exception ignored) {}
        }
        dispose();
        System.exit(0);
    }

    // ---------------------------------------------------------------- main

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {}

        SwingUtilities.invokeLater(() -> {
            if (!AuthorizationGate.accept(null)) {
                System.exit(0);
            }
            new WifiAuditApp().setVisible(true);
        });
    }
}
