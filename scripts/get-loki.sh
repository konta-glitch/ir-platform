#!/usr/bin/env bash
#
# get-loki.sh - prepare Loki-RS (github.com/Neo23x0/Loki-RS) for the collectors.
#
#   ./scripts/get-loki.sh                    for this computer
#   ./scripts/get-loki.sh windows-x86_64     for another one; more than one is fine
#
# Systems: linux-x86_64 linux-aarch64 macos-x86_64 macos-aarch64 windows-x86_64 windows-aarch64
#
# The result is tools/loki/<system>/. Copy it next to the collector (USB stick) and
# start that with  --loki DIR  (Linux, macOS) or  -Loki DIR  (Windows).
#
# Loki-RS is GPL-3.0 and is run as a separate program; it is not part of this
# repository. The YARA rules are YARA-Forge Core, the lists of known-bad names,
# hashes and addresses are Neo23x0/signature-base (Detection Rule License 1.1).

set -euo pipefail
VERSION=v2.13.1
sum_of() {      # from the release page; change them together with VERSION
    case $1 in
        linux-aarch64)   echo dc93733e344a5d446bac95d7112486bf11ed03983acb48759635612791e26fc3 ;;
        linux-x86_64)    echo ad8ccb7df33ce53b290a7c173b6ea895f6077b39ca7a11bc8ef8b74fe130134a ;;
        macos-aarch64)   echo a99b40cf1b48f59dddfe88bd9d0f5b29f079ad49fe035bc7bdec87fd86b96211 ;;
        macos-x86_64)    echo c9c79608710f3d835e1af88bd0aac433f5332c37d3619424883b0294aec1b356 ;;
        windows-aarch64) echo beb6553c54723706da94408d4123698408c55da1569a85b4f0855d568a8034bc ;;
        windows-x86_64)  echo 057a213435e3f465be8826f9914d9fcd605f370368d462fe6791f7d0758ddf49 ;;
        *) return 1 ;;
    esac
}
if [ $# = 0 ]; then
    case $(uname -s) in Linux) os=linux ;; Darwin) os=macos ;; MINGW*|MSYS*) os=windows ;; *) echo "Name the system" >&2; exit 2 ;; esac
    case $(uname -m) in arm64|aarch64) cpu=aarch64 ;; *) cpu=x86_64 ;; esac
    set -- "$os-$cpu"
fi
for system in "$@"; do sum_of "$system" >/dev/null || { echo "Unknown system: $system" >&2; exit 2; }; done

ROOT=$(cd "$(dirname "$0")/.." && pwd)/tools/loki
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
get() { curl -fsSL --retry 3 "$1" -o "$2"; }
# Git Bash on Windows has no unzip, but Windows has a tar that reads zip.
unpack() {
    if command -v unzip >/dev/null; then unzip -q "$1" -d "$2"
    else mkdir -p "$2"; "$(cygpath -u "$SYSTEMROOT")/System32/tar.exe" -xf "$(cygpath -w "$1")" -C "$(cygpath -w "$2")"; fi
}
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

echo "Lists of signature-base"
mkdir "$TMP/iocs"
for f in filename-iocs.txt hash-iocs.txt c2-iocs.txt; do
    get "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/$f" "$TMP/iocs/$f"
done
echo "YARA-Forge Core rules"
get https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip "$TMP/rules.zip"
unpack "$TMP/rules.zip" "$TMP/rules"
rules=$(find "$TMP/rules" -name '*.yar' | head -n 1)
[ -s "$rules" ] || { echo "The YARA-Forge package holds no rules" >&2; exit 1; }

for system in "$@"; do
    case $system in windows-*) ext=zip ;; *) ext=tar.gz ;; esac
    name="loki-$system-$VERSION.$ext"
    echo "$name"
    get "https://github.com/Neo23x0/Loki-RS/releases/download/$VERSION/$name" "$TMP/$name"
    [ "$(sha "$TMP/$name")" = "$(sum_of "$system")" ] || { echo "Wrong SHA-256 of $name: not installed" >&2; exit 1; }
    new="$TMP/$system"; mkdir "$new"
    if [ $ext = zip ]; then unpack "$TMP/$name" "$new"; else tar -xzf "$TMP/$name" -C "$new"; fi
    program=$(find "$new" -type f \( -name loki -o -name loki.exe \) | head -n 1)
    [ -n "$program" ] || { echo "No program in $name" >&2; exit 1; }
    from=$(dirname "$program")
    cp "$TMP"/iocs/*.txt "$from/signatures/iocs/"
    cp "$rules" "$from/signatures/yara/yara-rules-core.yar"
    mkdir -p "$ROOT"; rm -rf "${ROOT:?}/$system"; mv "$from" "$ROOT/$system"
    echo "  ready: $ROOT/$system"
done
