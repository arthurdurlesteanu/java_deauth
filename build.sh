#!/usr/bin/env bash
# Compile the WiFi Audit Swing app. Requires JDK 17+ (developed on JDK 26).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out
javac -d out $(find src -name '*.java')
echo "Built -> out/  (run with ./run.sh)"
