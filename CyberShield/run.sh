#!/bin/sh
# Compile and run CyberShield (Linux / macOS). Needs JDK 17+ (JDK 21 recommended).
set -e
cd "$(dirname "$0")"
mkdir -p bin
javac -d bin $(find src -name "*.java")
if [ "$1" = "test" ]; then
  java -cp bin SelfTest
elif [ "$1" = "web" ]; then
  shift
  java -cp bin web.WebMain "$@"
else
  java -cp bin Main
fi
