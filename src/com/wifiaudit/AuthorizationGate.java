package com.wifiaudit;

import javax.swing.*;
import java.awt.*;

/**
 * Startup gate. This tool sends disruptive management frames; it must only be
 * used on networks the operator owns or is explicitly authorized to test.
 * The user must actively accept before the main window opens.
 */
public final class AuthorizationGate {

    private AuthorizationGate() {}

    public static boolean accept(Component parent) {
        JTextArea text = new JTextArea(
                "WiFi Audit — Authorized Use Only\n\n" +
                "This application drives the aircrack-ng suite (airmon-ng, airodump-ng,\n" +
                "aireplay-ng) to scan for networks and transmit 802.11 management frames,\n" +
                "including deauthentication frames.\n\n" +
                "Deauthentication disconnects clients and is a disruptive (denial-of-\n" +
                "service) action. In most jurisdictions, transmitting these frames\n" +
                "against networks you do not own or lack written permission to test is\n" +
                "illegal.\n\n" +
                "By continuing you confirm that:\n" +
                "  • You will only target networks you own, or for which you hold\n" +
                "    explicit written authorization (e.g. a signed penetration-test\n" +
                "    engagement / rules of engagement).\n" +
                "  • You accept full responsibility for how this tool is used.\n\n" +
                "If you cannot confirm the above, choose Exit.");
        text.setEditable(false);
        text.setOpaque(false);
        text.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 12));

        Object[] options = {"I am authorized — Continue", "Exit"};
        int choice = JOptionPane.showOptionDialog(
                parent, text, "Authorization required",
                JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE,
                null, options, options[1]);
        return choice == 0;
    }
}
