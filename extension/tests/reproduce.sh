#!/usr/bin/env bash
# Builds the published and the patched library in new copies and runs the three test programs with both.
# Needs: bash, perl, patch, a C++17 compiler, and Crypto++ (set CXXFLAGS and LDFLAGS if it is not in a standard folder).
# Usage: ./reproduce.sh [sessions]     (default 100; the paper uses 2,000 for tamper, 1,000 for attack, and up to 4,000 for loss)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; repo="$(cd "$here/../.." && pwd)"; runs="${1:-100}"; cxx="${CXX:-g++}"
work="$(mktemp -d)"; mkdir "$work/published" "$work/patched"
cp -R "$repo/VaultBox" "$work/published/"; cp -R "$repo/VaultBox" "$work/patched/"
# The library contains the patch since December 28, 2026, so the published code is made by taking the patch out again.
fixes="$here/../patch/vaultbox_fixes.patch"
if grep -q "struct vbReport" "$repo/VaultBox/lib.hpp"; then (cd "$work/published" && patch -s -R -p1 < "$fixes"); else (cd "$work/patched" && patch -s -p1 < "$fixes"); fi
for v in published patched; do                     # logging off; the published reader calls exit(0) when decoding fails, a test needs an exception
    perl -pi -e 's/#define logEnable true/#define logEnable false/; s/#include <random>/#include <random>\n#include <stdexcept>/' "$work/$v/VaultBox/lib.hpp"
    perl -pi -e 's/^(\s*)exit\(0\);/$1throw std::runtime_error("not enough symbols");/' "$work/$v/VaultBox/lib.cpp"
done
flags="-std=c++17 -O2 ${CXXFLAGS:-}"; libs="${LDFLAGS:-} -lcryptopp"
build() { $cxx $flags ${4:-} -I"$work/$1/VaultBox" "$here/$2.cpp" "$work/$1/VaultBox/lib.cpp" -o "$work/$3" $libs; }
build published attack attack_published; build patched attack attack_patched
build published tamper tamper_published -DPUBLISHED; build patched tamper tamper_patched
build published loss loss_published
for v in published patched; do echo "== attack.cpp with the $v library: schedule, attack, trials, key found, alerts, line gone, undetected"; "$work/attack_$v" "$runs"; done
echo "== tamper.cpp: library, case, number, sessions, stopped, rejected, entries, wrong, lines, complete, line alerts, not read, next lines, next alerts"
"$work/tamper_published" "$runs" 1; "$work/tamper_patched" "$runs" 1
echo "== loss.cpp, small sessions: part, method, lines, messages, loss, sessions, sessions with every line, lines, sessions with every copy, silent gaps"; "$work/loss_published" small 7 "$runs"
echo "built in $work"
