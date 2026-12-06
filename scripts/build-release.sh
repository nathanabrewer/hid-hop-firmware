#!/usr/bin/env bash
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0
#
# build-release.sh — build the open firmware images the web flasher serves,
# check them, and put them in docs/firmware/.
#
# From a clean checkout of one commit, builds the default image (the
# Bluetooth keyboard bridge: no FIDO2, no Bluetooth mesh, no laboratory or
# debug options) for:
#   raytac_mdbt50q_cx_40  zephyr.bin, zephyr.dat, manifest.json (Nordic DFU,
#                         for the web flasher)
#   xiao_nrf52840         hid-hop-xiao.uf2 (copied onto the board's drive)
# Each image is checked by scripts/check_release_image.py: its configuration,
# its symbols, the absence of the mesh keys and its commit stamp. Nothing is
# written to docs/firmware/ unless every check passes. build-info.json names
# the commit, every SDK project's commit, the compiler and the build tools
# (each with its SHA-256) and lists every served file with its size and
# SHA-256, so the files on the site can be matched against this build.
#
# Usage:
#   scripts/build-release.sh [-o OUTDIR]
#
# The environment names the SDK and the toolchain, and nothing else is taken
# from it: ZEPHYR_BASE (the zephyr folder of the west workspace, which must
# be the SDK scripts/release-sdk.txt pins), ZEPHYR_SDK_INSTALL_DIR (the
# Zephyr SDK), PATH (west, CMake, Ninja, nrfutil) and HOME; WEST_PYTHON, if
# set, is passed to CMake. Every tool runs with only these and fixed values.
# The Docker image is not used: its builds carry no commit stamp, so they
# could never pass the checks. The DFU package needs the host's `nrfutil`
# with nrf5sdk-tools (`nrfutil install nrf5sdk-tools`). OUTDIR (default dist)
# receives the DFU zip. The build time stamped into the images is the
# commit's time, so a rebuild of the same commit with the same SDK gives the
# same bytes.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
cd "$ROOT"

OUTDIR="dist"
RAYTAC=raytac_mdbt50q_cx_40
XIAO=xiao_nrf52840
SDK_PINS="$SCRIPT_DIR/release-sdk.txt"
# The application version written into the DFU init packet (zephyr.dat). It
# is set here, in the tree, so the published package follows from the commit
# alone; a release that needs another version changes it in a commit.
DFU_APP_VERSION=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--out)    OUTDIR="$2"; shift 2;;
    -h|--help)   sed -n '2,33p' "$0"; exit 0;;
    *) echo "Unknown option: $1" >&2; exit 1;;
  esac
done

die() { echo "!! $*" >&2; exit 1; }

# Configuration must come from the tree alone. Zephyr's build reads these
# from the environment (zephyr_get and $ENV in zephyr/cmake), and CMake reads
# the compiler and linker flags and every CMAKE_* variable; west reads its
# configuration files from the WEST_CONFIG_* paths. APP_VERSION once set the
# DFU package's version, which is now DFU_APP_VERSION above. The tools below
# never see any of these (they run in a fixed environment), but a release
# asked for with one of them set is refused rather than quietly built without.
OUTSIDE_CONFIGURATION=(
  CONF_FILE OVERLAY_CONFIG EXTRA_CONF_FILE DTC_OVERLAY_FILE EXTRA_DTC_OVERLAY_FILE
  EXTRA_DTC_FLAGS DTS_EXTRA_CPPFLAGS SNIPPET SHIELD BOARD BOARD_ROOT SOC_ROOT ARCH_ROOT
  DTS_ROOT MODULE_EXT_ROOT SCA_ROOT ZEPHYR_SCA_VARIANT BOARD_EXTENSIONS
  APPLICATION_CONFIG_DIR ZEPHYR_BOARD_ALIASES SYSBUILD_MAIN_APP SYSBUILD_NAME
  ZEPHYR_MODULES ZEPHYR_EXTRA_MODULES EXTRA_ZEPHYR_MODULES
  EXTRA_CFLAGS EXTRA_CXXFLAGS EXTRA_AFLAGS EXTRA_LDFLAGS
  CFLAGS CXXFLAGS CPPFLAGS ASMFLAGS LDFLAGS CC CXX ASM CROSS_COMPILE TOOLCHAIN_ROOT
  WEST_CONFIG_LOCAL WEST_CONFIG_GLOBAL WEST_CONFIG_SYSTEM
  PYTHONPATH PYTHONHOME
  APP_VERSION
)
for var in "${OUTSIDE_CONFIGURATION[@]}"; do
  if [[ -n "${!var+set}" ]]; then
    echo "!! $var is set in the environment; a release build takes no outside configuration." >&2
    exit 1
  fi
done
if compgen -e | grep -q '^CMAKE_'; then
  echo "!! CMAKE_* variables are set in the environment:" >&2
  compgen -e | grep '^CMAKE_' >&2
  exit 1
fi
if [[ -n "${ZEPHYR_TOOLCHAIN_VARIANT:-}" && "$ZEPHYR_TOOLCHAIN_VARIANT" != zephyr ]]; then
  echo "!! ZEPHYR_TOOLCHAIN_VARIANT is $ZEPHYR_TOOLCHAIN_VARIANT; release images use the Zephyr SDK." >&2
  exit 1
fi

# The SDK and the toolchain the environment names, as real paths.
[[ -n "${ZEPHYR_BASE:-}" && -d "$ZEPHYR_BASE" ]] \
  || die "ZEPHYR_BASE must name the zephyr folder of the west workspace."
[[ -n "${ZEPHYR_SDK_INSTALL_DIR:-}" && -f "$ZEPHYR_SDK_INSTALL_DIR/sdk_version" ]] \
  || die "ZEPHYR_SDK_INSTALL_DIR must name a Zephyr SDK (a folder holding sdk_version)."
ZEPHYR_BASE="$(cd "$ZEPHYR_BASE" && pwd -P)"
SDK_DIR="$(cd "$ZEPHYR_SDK_INSTALL_DIR" && pwd -P)"
# The SDK's compiler for these boards. The builds must use exactly this one,
# and build-info.json records its SHA-256.
GCC="$SDK_DIR/arm-zephyr-eabi/bin/arm-zephyr-eabi-gcc"
[[ -f "$GCC" && -x "$GCC" ]] || die "The Zephyr SDK has no compiler at $GCC"
# Some SDK and toolchain pairs need west's own Python named to CMake. It is
# then part of the build, so it must be a real interpreter, and its path and
# SHA-256 go into build-info.json.
if [[ -n "${WEST_PYTHON:-}" ]]; then
  [[ "$WEST_PYTHON" == /* && -f "$WEST_PYTHON" && -x "$WEST_PYTHON" ]] \
    || die "WEST_PYTHON must be the absolute path of a Python interpreter (is $WEST_PYTHON)."
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/hidhop-release.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/stage"
mkdir "$STAGE" "$WORK/tmp" "$WORK/xdg-cache" "$WORK/zephyr-cache" "$WORK/pycache"

# git, west (and CMake, Ninja and the compiler under it), nrfutil and Python
# run with exactly these variables and nothing inherited, so neither the
# checks nor the builds can be pointed elsewhere by the caller's environment
# (GIT_DIR, say, or a compiler wrapper). The build's Python scripts use the
# toolchain's own packages, never the user's site-packages. Caches start
# empty with every release: Zephyr's toolchain capability cache
# (USER_CACHE_DIR, set on the build command line, since on macOS Zephyr does
# not read XDG_CACHE_HOME), Python's bytecode (no .pyc file left in an SDK
# folder is loaded) and temporary files.
RELEASE_ENV=(env -i
  PATH="$PATH" HOME="$HOME"
  ZEPHYR_BASE="$ZEPHYR_BASE" ZEPHYR_SDK_INSTALL_DIR="$SDK_DIR" ZEPHYR_TOOLCHAIN_VARIANT=zephyr
  PYTHONNOUSERSITE=1 PYTHONPYCACHEPREFIX="$WORK/pycache"
  TZ=UTC LANG=C
  XDG_CACHE_HOME="$WORK/xdg-cache" TMPDIR="$WORK/tmp"
)
in_release_env() { "${RELEASE_ENV[@]}" "$@"; }
# Python here always runs with -I (no environment, no user packages, not the
# script's folder on sys.path) and -B: -I also drops PYTHONPYCACHEPREFIX, and
# importing the checker would otherwise leave a __pycache__ folder in the
# tree, which the next release would then refuse.

# Files git ignores are invisible to git status, yet a build can read them
# (Kconfig and CMake take some files by wildcard). This prints the ignored
# files of a checkout that its rule does not allow. Only files are listed:
# an empty ignored folder holds nothing a build could read.
#   sdk  Python bytecode inside a __pycache__ folder. The build never reads
#        it: its Python takes bytecode only from PYTHONPYCACHEPREFIX. A .pyc
#        file anywhere else is refused, since Python imports one that has no
#        source beside it.
#   app  Build output: the top-level build/, build-*/ and dist/ folders and
#        fido/target/, the release's own outputs among them. A build reads
#        only its own folder, which west build -p always empties first.
#        Also the secure element chip files in docs/secure-element/, which
#        hold one chip's values and so stay out of git: the build reads that
#        folder only inside CMakeLists.txt's if(CONFIG_HIDHOP_SE_PROVISION),
#        which stops the build unless -DHIDHOP_SE_PROVISION=ON is given. The
#        release gives OFF, and check_release_image.py refuses an image
#        configured with CONFIG_HIDHOP_SE_PROVISION=y.
# Both rules allow .DS_Store files (Finder's folder metadata).
unexpected_ignored_files() {  # sdk|app, checkout
  local listing
  listing="$(in_release_env git -C "$2" ls-files --others --ignored --exclude-standard)" \
    || die "git ls-files failed in $2"
  awk -v rule="$1" '
    $0 == "" || /(^|\/)\.DS_Store$/ { next }
    rule == "sdk" && /(^|\/)__pycache__\/[^\/]+\.pyc$/ { next }
    rule == "app" && /^(build|build-[^\/]+|dist|fido\/target)\// { next }
    rule == "app" && /^docs\/secure-element\/[^\/]+$/ { next }
    { print }' <<< "$listing"
}

# The tools the release runs, as the release environment finds them on PATH.
# build-info.json records each one's path, version line and SHA-256, and for
# a script (west) also the interpreter its first line names. These records
# say what was used; the control is an independent rebuild that matches.
RELEASE_TOOLS=(cmake ninja west nrfutil git dtc python3)
: > "$WORK/tools.tsv"
for tool in "${RELEASE_TOOLS[@]}"; do
  tool_path="$(in_release_env /bin/sh -c 'command -v -- "$1"' sh "$tool")" \
    || die "$tool is not on PATH"
  [[ "$tool_path" == /* && -f "$tool_path" ]] || die "$tool is not a program on PATH ($tool_path)"
  tool_version="$(in_release_env "$tool_path" --version 2>&1)" || die "$tool --version failed"
  printf '%s\t%s\t%s\n' "$tool" "$tool_path" "${tool_version%%$'\n'*}" >> "$WORK/tools.tsv"
done
# `nrfutil pkg` runs programs that nrfutil installs in its own folder
# ($HOME/.nrfutil/bin, as the release environment sets no NRFUTIL_HOME):
# the pkg command and the legacy nRF5 SDK tools that write zephyr.dat.
for tool in nrfutil-pkg nrfutil-nrf5sdk-tools; do
  tool_path="$HOME/.nrfutil/bin/$tool"
  [[ -f "$tool_path" && -x "$tool_path" ]] || die "nrfutil's $tool is not installed at $tool_path"
  tool_version="$(in_release_env "$tool_path" --version 2>&1)" || tool_version=""
  # nrfutil-pkg has no --version and prints its usage instead.
  [[ -n "$tool_version" && "$tool_version" != Usage:* ]] || tool_version="(reports no version)"
  printf '%s\t%s\t%s\n' "$tool" "$tool_path" "${tool_version%%$'\n'*}" >> "$WORK/tools.tsv"
done

# west passes build.cmake-args from its configuration to every build.
if west_args="$(in_release_env west config build.cmake-args 2>/dev/null)" && [[ -n "$west_args" ]]; then
  echo "!! west's configuration sets build.cmake-args ($west_args); remove it for a release build." >&2
  exit 1
fi

# The SDK must be exactly the pinned one, unchanged:
#  - every active west project at the commit scripts/release-sdk.txt names
#    for it, or else at the commit the manifest names; a project the
#    manifest gives a tag or branch (which a local clone can move) must be
#    pinned in that file, and so must the manifest repository itself;
#  - each at the commit west last checked out for it (manifest-rev), which
#    is where west reads imported manifests from;
#  - no changed, staged or untracked file in any project, a .DS_Store file
#    aside (Finder's folder metadata, which no build step reads), no ignored
#    file but Python bytecode caches (unexpected_ignored_files above), and no
#    file git has been told to ignore changes to;
#  - the Zephyr tree west builds from is the one checked here: ZEPHYR_BASE
#    is this workspace's zephyr project, and west's configuration does not
#    tell it to prefer another (zephyr.base-prefer=configfile).
# Writes "name commit" for every project to the given file and sets NRF_DIR.
require_pristine_sdk() {  # output file
  local out="$1" name revision sha path head top pin prefer projects status flagged ignored
  local zephyr_path="" bad=0
  prefer="$(in_release_env west config zephyr.base-prefer 2>/dev/null)" || prefer=""
  if [[ -n "$prefer" && "$prefer" != env ]]; then
    die "west's configuration sets zephyr.base-prefer=$prefer; a release build takes Zephyr from ZEPHYR_BASE (unset it or set it to env)."
  fi
  projects="$(in_release_env west list -f '{name} {revision} {sha} {abspath}')" \
    || die "west list failed: cannot check the SDK"
  NRF_DIR=""
  : > "$out"
  while read -r name revision sha path; do
    head="$(in_release_env git -C "$path" rev-parse HEAD 2>/dev/null)" || head=""
    top="$(in_release_env git -C "$path" rev-parse --show-toplevel 2>/dev/null)" || top=""
    if [[ -z "$head" || -z "$top" || ! "$top" -ef "$path" ]]; then
      echo "!! SDK project $name has no git checkout of its own at $path" >&2; bad=1; continue
    fi
    pin="$(awk -v n="$name" '$1 == n { print $2 }' "$SDK_PINS")"
    if [[ "$revision" =~ ^[0-9a-f]{40}$ ]]; then
      [[ "$head" == "$revision" ]] \
        || { echo "!! SDK project $name is at $head, not at its manifest revision $revision" >&2; bad=1; }
    elif [[ -z "$pin" ]]; then
      echo "!! SDK project $name follows $revision, which can move, and release-sdk.txt pins no commit for it" >&2
      bad=1
    fi
    if [[ -n "$pin" && "$head" != "$pin" ]]; then
      echo "!! SDK project $name is at $head, not at $pin as release-sdk.txt pins" >&2; bad=1
    fi
    if [[ "$sha" != "N/A" && "$head" != "$sha" ]]; then
      echo "!! SDK project $name is not at the revision west checked out ($head, manifest-rev $sha)" >&2; bad=1
    fi
    # (grep reads the whole listing: with pipefail, grep -q could stop
    # early, fail git with SIGPIPE and so hide a match.)
    flagged="$(in_release_env git -C "$path" ls-files -v)" || die "git ls-files failed in $path"
    flagged="$(grep -E '^[a-zS] ' <<< "$flagged" || true)"
    if [[ -n "$flagged" ]]; then
      echo "!! SDK project $name has files marked assume-unchanged or skip-worktree:" >&2
      echo "$flagged" >&2; bad=1
    fi
    status="$(in_release_env git -C "$path" status --porcelain --untracked-files=all)" \
      || die "git status failed in $path"
    status="$(grep -vE '^\?\? (.*/)?\.DS_Store$' <<< "$status" || true)"
    if [[ -n "$status" ]]; then
      echo "!! SDK project $name has local changes or new files:" >&2
      echo "$status" >&2; bad=1
    fi
    ignored="$(unexpected_ignored_files sdk "$path")" || exit 1
    if [[ -n "$ignored" ]]; then
      echo "!! SDK project $name has ignored files other than Python bytecode caches:" >&2
      echo "$ignored" >&2; bad=1
    fi
    [[ "$name" == zephyr ]] && zephyr_path="$path"
    [[ "$name" == manifest ]] && NRF_DIR="$path"
    echo "$name $head" >> "$out"
  done <<< "$projects"
  # Every pinned project must be here, or the pins describe another SDK.
  while read -r name pin _; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    awk -v n="$name" '$1 == n { found = 1 } END { exit !found }' "$out" \
      || { echo "!! release-sdk.txt pins $name, which is not an active project of this workspace" >&2; bad=1; }
  done < "$SDK_PINS"
  if [[ -z "$zephyr_path" || ! "$zephyr_path" -ef "$ZEPHYR_BASE" ]]; then
    echo "!! ZEPHYR_BASE ($ZEPHYR_BASE) is not this workspace's zephyr project (${zephyr_path:-none})" >&2
    bad=1
  fi
  [[ $bad == 0 ]] || die "Release images are built only from the pinned, unmodified SDK."
}

# The images must be exactly one commit: no changes, no new files, no
# ignored file outside the build output folders (unexpected_ignored_files
# above), and no file git has been told to ignore changes to.
require_clean_commit() {  # [expected HEAD]
  local status flagged ignored
  status="$(in_release_env git status --porcelain --untracked-files=normal)" || die "git status failed"
  if [[ -n "$status" ]]; then
    echo "!! The tree has uncommitted changes or new files:" >&2
    echo "$status" >&2
    echo "!! Commit or remove them; published images are built from a commit." >&2
    exit 1
  fi
  ignored="$(unexpected_ignored_files app "$ROOT")" || exit 1
  if [[ -n "$ignored" ]]; then
    echo "!! The tree has ignored files outside the build output folders:" >&2
    echo "$ignored" >&2
    echo "!! Remove them: the commit does not hold them, and a build could read them." >&2
    exit 1
  fi
  flagged="$(in_release_env git ls-files -v)" || die "git ls-files failed"
  flagged="$(grep -E '^[a-zS] ' <<< "$flagged" || true)"
  if [[ -n "$flagged" ]]; then
    echo "!! Files are marked assume-unchanged or skip-worktree:" >&2
    echo "$flagged" >&2
    exit 1
  fi
  if [[ -n "${1:-}" && "$(in_release_env git rev-parse HEAD)" != "$1" ]]; then
    echo "!! HEAD moved during the build" >&2
    exit 1
  fi
}
require_clean_commit
require_pristine_sdk "$WORK/sdk-before.txt"
COMMIT="$(in_release_env git rev-parse HEAD)"
SHORT="$(in_release_env git rev-parse --short HEAD)"
# The stamped build time is the commit's (CMake honours SOURCE_DATE_EPOCH).
SOURCE_DATE_EPOCH="$(in_release_env git log -1 --format=%ct HEAD)"
RELEASE_ENV+=(SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH")

# Every option that adds something to the image is named and set off, so the
# published image is the default one whatever a build directory holds.
DEFAULT_OPTIONS=(-DHIDHOP_MESH_BENCH=OFF -DHIDHOP_FIDO2_LAB=OFF
                 -DHIDHOP_USB_UPDATE=OFF -DHIDHOP_SE_PROVISION=OFF)
if [[ -n "${WEST_PYTHON:-}" ]]; then
  DEFAULT_OPTIONS+=(-DWEST_PYTHON="$WEST_PYTHON")
fi
# Nothing compiled outside this build is reused: no ccache (Zephyr uses it
# whenever it finds it, and its cache outlives a pristine build), and an
# empty Zephyr toolchain capability cache.
BUILD_OPTIONS=(-DUSE_CCACHE=0 -DUSER_CACHE_DIR="$WORK/zephyr-cache")

# Each build must have used the compiler and the Zephyr tree checked above,
# and no ccache. This is checked rather than assumed: CMake can find another
# toolchain through its user package registry, and the nRF Connect SDK's
# CMake package can take the compiler from a toolchain bundle it finds there.
require_build_inputs() {  # build dir
  local dir="$1" cc zb
  cc="$(sed -n 's/^CMAKE_C_COMPILER:[A-Z]*=//p' "$dir/CMakeCache.txt")"
  zb="$(sed -n 's/^ZEPHYR_BASE:[A-Z]*=//p' "$dir/CMakeCache.txt")"
  [[ -n "$cc" && "$cc" -ef "$GCC" ]] || die "$dir was compiled with ${cc:-an unknown compiler}, not $GCC"
  [[ -n "$zb" && "$zb" -ef "$ZEPHYR_BASE" ]] \
    || die "$dir was configured with ZEPHYR_BASE ${zb:-unset}, not $ZEPHYR_BASE"
  if grep -q '^CCACHE_FOUND:' "$dir/CMakeCache.txt" \
      || grep -qE 'command = [^ ]*ccache ' "$dir/CMakeFiles/rules.ninja"; then
    die "$dir was compiled through ccache"
  fi
}

build_board() {  # board
  local board="$1" dir="build-release-$1"
  echo ">> Building $board at $SHORT (pristine)…"
  in_release_env west build -p always -b "$board" -d "$dir" . -- \
    -DBOARD_ROOT="$ROOT" "${DEFAULT_OPTIONS[@]}" "${BUILD_OPTIONS[@]}"
  [[ -f "$dir/zephyr/zephyr.bin" ]] || { echo "!! $board: zephyr.bin missing" >&2; exit 1; }
  require_build_inputs "$dir"
}

build_board "$RAYTAC"
build_board "$XIAO"
# Nothing may have changed while the builds ran.
require_clean_commit "$COMMIT"
require_pristine_sdk "$WORK/sdk-after.txt"
cmp -s "$WORK/sdk-before.txt" "$WORK/sdk-after.txt" || die "The SDK changed during the build"
[[ -f "build-release-$XIAO/zephyr/zephyr.uf2" ]] \
  || { echo "!! $XIAO: zephyr.uf2 missing (CONFIG_BUILD_OUTPUT_UF2)" >&2; exit 1; }

echo ">> Packaging the Nordic Secure DFU bundle for ${RAYTAC}…"
mkdir -p "$OUTDIR"
PKG="$OUTDIR/hid-hop-${RAYTAC}.zip"
in_release_env nrfutil pkg generate \
  --hw-version 52 --sd-req 0x00 \
  --application "build-release-$RAYTAC/zephyr/zephyr.hex" \
  --application-version "$DFU_APP_VERSION" \
  "$PKG"
unzip -o -q "$PKG" -d "$STAGE"
cmp "$STAGE/zephyr.bin" "build-release-$RAYTAC/zephyr/zephyr.bin" \
  || { echo "!! The DFU package's image differs from the build" >&2; exit 1; }
cp "build-release-$XIAO/zephyr/zephyr.uf2" "$STAGE/hid-hop-xiao.uf2"

echo ">> Checking the images…"
for board in "$RAYTAC" "$XIAO"; do
  in_release_env python3 -I -B scripts/check_release_image.py \
    --config "build-release-$board/zephyr/.config" \
    --elf "build-release-$board/zephyr/zephyr.elf" \
    --commit "$SHORT" \
    "build-release-$board/zephyr/zephyr.bin" "build-release-$board/zephyr/zephyr.hex"
done
in_release_env python3 -I -B scripts/check_release_image.py --commit "$SHORT" \
  "$STAGE/zephyr.bin" "$STAGE/zephyr.dat" "$STAGE/manifest.json" "$STAGE/hid-hop-xiao.uf2"

# The UF2 file must hold exactly the XIAO build's image, at its load address.
# UF2 carries 256 data bytes per block, so the last block may be padded; the
# padding must be shorter than a block and erased-flash or zero bytes only.
in_release_env python3 -I -B - "$STAGE/hid-hop-xiao.uf2" "build-release-$XIAO/zephyr/zephyr.bin" <<'PY'
import sys
sys.path.insert(0, "scripts")
from check_release_image import uf2_to_bytes
start, flat, family = uf2_to_bytes(open(sys.argv[1], "rb").read())
image = open(sys.argv[2], "rb").read()
pad = flat[len(image):]
if (start != 0x27000 or family != 0xADA52840 or flat[:len(image)] != image
        or len(pad) >= 256 or not set(pad) <= {0x00, 0xFF}):
    sys.exit("!! hid-hop-xiao.uf2 does not hold the XIAO image at 0x27000 (nRF52840)")
print("ok   hid-hop-xiao.uf2 holds the XIAO image at 0x27000 (%d bytes of block padding)" % len(pad))
PY

# The SDK the images were built with: its version, every project's commit,
# the compiler and, if named, west's Python.
NCS_VERSION="$(tr -d '[:space:]' < "$NRF_DIR/VERSION" 2>/dev/null || echo unknown)"
SDK_TOOLCHAIN="$(tr -d '[:space:]' < "$SDK_DIR/sdk_version")"
# The C library each image was linked with, from its build configuration.
libc_of() {  # .config
  if grep -q '^CONFIG_PICOLIBC_USE_MODULE=y' "$1"; then echo "picolibc, built from the SDK's picolibc module"
  elif grep -q '^CONFIG_PICOLIBC=y' "$1"; then echo "picolibc, from the toolchain"
  elif grep -q '^CONFIG_MINIMAL_LIBC=y' "$1"; then echo "Zephyr minimal libc"
  elif grep -q '^CONFIG_NEWLIB_LIBC=y' "$1"; then echo "newlib, from the toolchain"
  else echo unknown; fi
}
LIBC_RAYTAC="$(libc_of "build-release-$RAYTAC/zephyr/.config")"
LIBC_XIAO="$(libc_of "build-release-$XIAO/zephyr/.config")"

in_release_env python3 -I -B - "$STAGE" "$RAYTAC" "$XIAO" "$SHORT" "$COMMIT" "$DFU_APP_VERSION" \
  "$NCS_VERSION" "$WORK/sdk-before.txt" "$WORK/tools.tsv" "$SDK_TOOLCHAIN" "$GCC" \
  "${WEST_PYTHON:-}" "$HOME" "$SOURCE_DATE_EPOCH" "$LIBC_RAYTAC" "$LIBC_XIAO" <<'PY'
import hashlib, json, os, shutil, sys, time
(stage, raytac, xiao, short, commit, app_version, ncs, projects_file, tools_file,
 toolchain, gcc, west_python, home, epoch, libc_raytac, libc_xiao) = sys.argv[1:]
def sha256_of(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()
def public_path(path):
    # build-info.json is published: a path in the home folder (as named or
    # with its links resolved) is written from "~", so it names no account.
    for home_dir in {home.rstrip("/"), os.path.realpath(home).rstrip("/")} if home else ():
        if home_dir and (path == home_dir or path.startswith(home_dir + "/")):
            return "~" + path[len(home_dir):]
    return path
def program(path, version=None):
    # The path as found, the file it resolves to (if it is a link) and the
    # SHA-256 of that file, which is what runs.
    real = os.path.realpath(path)
    record = {"path": public_path(path)}
    if version is not None:
        record["version"] = version
    record["sha256"] = sha256_of(real)
    if real != path:
        record["file"] = public_path(real)
    return record
def script_interpreter(path):
    # The interpreter a script's "#!" line names; for "#!/usr/bin/env name",
    # the name as found on PATH.
    with open(path, "rb") as f:
        first = f.readline(4096)
    if not first.startswith(b"#!"):
        return None
    words = first[2:].decode("utf-8", "replace").split()
    if words and os.path.basename(words[0]) == "env":
        names = [w for w in words[1:] if not w.startswith("-") and "=" not in w]
        return shutil.which(names[0]) if names else None
    return words[0] if words else None
tools = {}
with open(tools_file) as f:
    for line in f:
        name, path, version = line.rstrip("\n").split("\t", 2)
        tools[name] = program(path, version)
        interpreter = script_interpreter(os.path.realpath(path))
        if interpreter:
            tools[name]["interpreter"] = program(interpreter)
def entry(name, board):
    data = open(os.path.join(stage, name), "rb").read()
    return {"board": board, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
projects = {}
with open(projects_file) as f:
    for line in f:
        name, sha = line.split()
        projects[name] = sha
files = {
    "zephyr.bin": entry("zephyr.bin", raytac),
    "zephyr.dat": entry("zephyr.dat", raytac),
    "manifest.json": entry("manifest.json", raytac),
    "hid-hop-xiao.uf2": entry("hid-hop-xiao.uf2", xiao),
}
sdk = {"ncs_version": ncs,
       "nrf_revision": projects["manifest"],
       "zephyr_revision": projects["zephyr"],
       "zephyr_sdk": toolchain,
       "compiler": {"path": public_path(gcc), "sha256": sha256_of(gcc)},
       "libc": {raytac: libc_raytac, xiao: libc_xiao},
       # The tools as the release found them on PATH.
       "tools": tools,
       # Every west project, by name; "manifest" is the nrf repository.
       "projects": projects}
if west_python:
    sdk["west_python"] = {"path": public_path(west_python), "sha256": sha256_of(west_python)}
info = {
    # The first four fields are what the flasher page shows.
    "board": raytac,
    "git_sha": short,
    "app_version": int(app_version),
    "bin_bytes": files["zephyr.bin"]["bytes"],
    "commit": commit,
    "clean_tree": True,
    "configuration": "default: Bluetooth keyboard bridge; no FIDO2, no Bluetooth mesh, "
                     "no laboratory or debug options",
    "sdk": sdk,
    "build_time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(epoch))),
    "files": files,
}
with open(os.path.join(stage, "build-info.json"), "w") as f:
    json.dump(info, f, indent=2)
    f.write("\n")
PY

echo ">> Writing docs/firmware/ …"
FW_DIR="docs/firmware"
# The folder holds exactly this build: anything left from before goes.
rm -rf "$FW_DIR"
mkdir -p "$FW_DIR"
for f in zephyr.bin zephyr.dat manifest.json hid-hop-xiao.uf2 build-info.json; do
  cp "$STAGE/$f" "$FW_DIR/$f"
done
in_release_env python3 -I -B scripts/check_release_image.py --served "$FW_DIR"

echo ""
echo "================ done ================"
echo "Commit      : $COMMIT"
echo "DFU package : $PKG"
echo "Flasher dir : $FW_DIR/ (zephyr.bin, zephyr.dat, manifest.json, hid-hop-xiao.uf2, build-info.json)"
cat "$FW_DIR/build-info.json"
