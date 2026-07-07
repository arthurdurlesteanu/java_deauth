package com.wifiaudit;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * Thin wrapper around {@link ProcessBuilder} for launching external CLI tools
 * (airmon-ng, airodump-ng, aireplay-ng, iw, ...) and streaming their output.
 *
 * Nothing here is privileged on its own; the wrapped tools are what require
 * root / capabilities. Keep the tool names configurable so the UI works on any
 * distro layout (some ship the aircrack-ng suite under /usr/sbin).
 */
public final class CommandRunner {

    private CommandRunner() {}

    /** Result of a blocking command execution. */
    public record Result(int exitCode, List<String> stdout, List<String> stderr) {
        public boolean ok() { return exitCode == 0; }
        public String stdoutText() { return String.join("\n", stdout); }
        public String stderrText() { return String.join("\n", stderr); }
    }

    /**
     * Run a command to completion and capture its output. Intended for short
     * lived commands (interface discovery, enabling monitor mode, one-shot
     * deauth bursts). Never call this on the Swing event dispatch thread.
     */
    public static Result run(List<String> command) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(command);
        Process p = pb.start();

        List<String> out = readAll(p, false);
        List<String> err = readAll(p, true);
        int code = p.waitFor();
        return new Result(code, out, err);
    }

    /**
     * Launch a long-running command (e.g. a continuous airodump-ng scan or a
     * continuous deauth stream). Each stdout/stderr line is delivered to the
     * supplied callback as it arrives. Returns the live {@link Process} so the
     * caller can terminate it (Process#destroy) when the user hits Stop.
     */
    public static Process stream(List<String> command, Consumer<String> onLine) throws IOException {
        ProcessBuilder pb = new ProcessBuilder(command).redirectErrorStream(true);
        Process p = pb.start();

        Thread reader = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    onLine.accept(line);
                }
            } catch (IOException ignored) {
                // Stream closed on process teardown — expected on Stop.
            }
        }, "cmd-reader-" + command.get(0));
        reader.setDaemon(true);
        reader.start();
        return p;
    }

    private static List<String> readAll(Process p, boolean err) throws IOException {
        List<String> lines = new ArrayList<>();
        var stream = err ? p.getErrorStream() : p.getInputStream();
        try (BufferedReader br = new BufferedReader(
                new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                lines.add(line);
            }
        }
        return lines;
    }

    /** True if an executable is resolvable on PATH (best-effort, cross-platform). */
    public static boolean available(String tool) {
        boolean windows = System.getProperty("os.name", "").toLowerCase().contains("win");
        try {
            Result r = run(List.of(windows ? "where" : "which", tool));
            return r.ok() && !r.stdout().isEmpty();
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            return false;
        }
    }
}
