#!/bin/sh
set -eu
cd "$(dirname "$0")"
app="build/神盾局.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
swiftc -warnings-as-errors macos/Launcher.swift macos/Usage.swift -o "$app/Contents/MacOS/ClaudeGuard"
cp macos/Info.plist "$app/Contents/Info.plist"
cp macos/Aegis.icns "$app/Contents/Resources/Aegis.icns"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
