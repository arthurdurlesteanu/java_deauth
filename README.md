# WiFi Audit — Java Swing UI (Windows / macOS / Linux)

A cross-platform desktop UI (pure Java Swing, no external libraries) for
wireless auditing, inspired by bettercap / the aircrack-ng workflow:

1. **Choose a network device** — discovers wireless interfaces.
2. **Scan & select networks** — lists nearby access points (name, channel,
   signal, encryption) in a live, auto-refreshing table. Click a row to target
   it.
3. **Send packets** — transmits **deauthentication** frames at the selected AP
   (broadcast or client-directed, configurable count).

A live console mirrors every command and its output.

## What works on which OS

Wireless capabilities are gated by the OS driver stack — this is a hardware/OS
reality, not a limitation of the UI. The app detects your platform at startup
and enables only what that platform can actually do:

| Capability                         | Linux | macOS | Windows |
|------------------------------------|:-----:|:-----:|:-------:|
| List interfaces                    |  ✅   |  ✅   |   ✅    |
| Scan / list access points          |  ✅   |  ✅*  |   ✅    |
| Enumerate **client stations**      |  ✅   |  ❌   |   ❌    |
| Monitor mode                       |  ✅   |  ❌   |   ❌    |
| **Deauth** packet injection        |  ✅   |  ❌   |   ❌    |

Underlying tools: **Linux** `nmcli`/`iw` + aircrack-ng (`airmon-ng`,
`airodump-ng`, `aireplay-ng`); **macOS** `system_profiler` + `wdutil`;
**Windows** `netsh wlan`.

**Why deauth is Linux-only:** monitor mode and raw 802.11 frame injection are
not exposed by the built-in Windows or macOS Wi-Fi drivers. There is no
user-space workaround; those two OSes can scan but cannot inject. On them the
packet-sending panel is disabled and says so.

### macOS notes (`*`)

- macOS **redacts network names (SSID) and BSSIDs** from `system_profiler`
  unless the app running the scan has **Location Services** permission. If you
  see `<redacted>`, grant Location to your terminal:
  **System Settings → Privacy & Security → Location Services → (your terminal)**,
  then rescan.
- BSSIDs of *nearby* APs are not exposed by macOS at all. The **connected**
  AP's real SSID/BSSID can be recovered via `sudo wdutil info`; the app does
  this best-effort with `sudo -n` (only if your sudo credentials are already
  cached — it never prompts). The connected AP is marked with `✔`.
- Macs have a single Wi-Fi card, so seeing only `en0` is expected.

## Requirements

- **JDK 17+** (developed on JDK 26).
- **Full attack features:** Linux + the **aircrack-ng** suite
  (`sudo apt install aircrack-ng`) + a **monitor-mode / injection-capable**
  adapter. Privileged tools are invoked with `sudo` (you'll be prompted).
- **Scanning only:** works out of the box on Windows and macOS.

## Build & run

```bash
./build.sh          # compile -> out/
./run.sh            # Linux / macOS
```

```bat
run.bat             :: Windows
```

Manual:

```bash
javac -d out $(find src -name '*.java')
java -cp out com.wifiaudit.WifiAuditApp
```

## ⚠️ Authorized use only

Deauthentication frames forcibly disconnect clients and constitute a
**disruptive / denial-of-service** action. Transmitting them against networks
you do not own or lack **written** permission to test is illegal in most
jurisdictions. The app shows an authorization gate at startup and confirms
before every deauth burst. Use it only on your own lab network or under a
signed penetration-test engagement.

## Project layout

| File | Responsibility |
|------|----------------|
| `WifiAuditApp.java`        | Main window, wiring, scan/deauth lifecycle |
| `AuthorizationGate.java`   | Startup consent dialog |
| `PlatformTools.java`       | Capability interface + shared helpers |
| `PlatformFactory.java`     | Selects the impl for the running OS |
| `LinuxTools.java`          | nmcli/iw scan + aircrack-ng monitor/deauth |
| `MacTools.java`            | system_profiler scan + wdutil enrichment |
| `WindowsTools.java`        | netsh scan |
| `CommandRunner.java`       | ProcessBuilder wrapper (blocking + streaming) |
| `AirodumpParser.java`      | Parses airodump-ng CSV (Linux monitor scan) |
| `AccessPoint.java` / `Station.java` | Data models |
| `ApTableModel.java` / `StationTableModel.java` | JTable models |

To retarget onto **bettercap**, swap the command lines in `LinuxTools.java`.
