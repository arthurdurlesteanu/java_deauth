@echo off
REM Launch the WiFi Audit UI on Windows.
REM Scanning uses netsh (no admin needed). Monitor mode / deauth are Linux-only.
setlocal
cd /d "%~dp0"
if not exist out (
  echo Building...
  javac -d out src\com\wifiaudit\*.java || goto :err
)
java -cp out com.wifiaudit.WifiAuditApp
goto :eof
:err
echo Build failed. Ensure a JDK 17+ is installed and on PATH.
