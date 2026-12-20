#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Iustin Pop
#
# Functional tests for completions/wan6-loopguard.bash.
# Usage: tests/completion_test.sh [path/to/wan6-loopguard]

set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
COMPLETION="$SCRIPT_DIR/../completions/wan6-loopguard.bash"
BIN="${1:-}"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

run_case() {
    COMP_LINE="$1"
    COMP_POINT=${#COMP_LINE}
    shift
    COMP_WORDS=("$@")
    COMP_CWORD=$(( ${#COMP_WORDS[@]} - 1 ))
    _wan6_loopguard
}

contains_reply() {
    local needle="$1" item
    for item in "${COMPREPLY[@]}"; do
        [[ "$item" == "$needle" ]] && return 0
    done
    return 1
}

run_suite() {
    local label="$1"

    # 1. -i / --interface completes live network interfaces (at least lo).
    run_case "wan6-loopguard -i " wan6-loopguard -i ""
    contains_reply "lo" || fail "$label: -i missing lo (got: ${COMPREPLY[*]})"

    run_case "wan6-loopguard --interface " wan6-loopguard --interface ""
    contains_reply "lo" || fail "$label: --interface missing lo (got: ${COMPREPLY[*]})"

    # 2. -t / --type completes blackhole and unreachable (both space and =).
    run_case "wan6-loopguard -t bl" wan6-loopguard -t bl
    [[ "${COMPREPLY[*]}" == "blackhole" ]] || fail "$label: -t bl -> '${COMPREPLY[*]}'"

    run_case "wan6-loopguard --type=un" wan6-loopguard --type = un
    [[ "${COMPREPLY[*]}" == "unreachable" ]] || fail "$label: --type=un -> '${COMPREPLY[*]}'"

    # 3. --color completes auto, always, never.
    run_case "wan6-loopguard --color=" wan6-loopguard --color = ""
    [[ "${COMPREPLY[*]}" == "auto always never" ]] || fail "$label: --color= -> '${COMPREPLY[*]}'"

    # 4. -m / --metric returns empty (no filename fallback).
    run_case "wan6-loopguard -m " wan6-loopguard -m ""
    [[ ${#COMPREPLY[@]} -eq 0 ]] || fail "$label: -m not empty ('${COMPREPLY[*]}')"

    # 5. -p / --proto succeeds cleanly and never suggests reserved protocols.
    run_case "wan6-loopguard -p " wan6-loopguard -p ""
    ! contains_reply "kernel" || fail "$label: -p suggested reserved 'kernel'"
    ! contains_reply "static" || fail "$label: -p suggested reserved 'static'"

    # 6. Boolean flag followed by '=' returns empty (split guard).
    run_case "wan6-loopguard --dry-run=" wan6-loopguard --dry-run = ""
    [[ ${#COMPREPLY[@]} -eq 0 ]] || fail "$label: --dry-run= not empty ('${COMPREPLY[*]}')"

    # 7. --diagnose narrows options to diagnose-compatible flags.
    run_case "wan6-loopguard --diagnose --" wan6-loopguard --diagnose --
    contains_reply "--color" || fail "$label: --diagnose missing --color"
    contains_reply "--interface" || fail "$label: --diagnose missing --interface"
    ! contains_reply "--flush-on-exit" || fail "$label: --diagnose included --flush-on-exit"
    ! contains_reply "--type" || fail "$label: --diagnose included --type"

    # 8. --flush narrows options to flush-compatible flags.
    run_case "wan6-loopguard --flush --" wan6-loopguard --flush --
    [[ "${COMPREPLY[*]}" == "--proto --dry-run --help --version" ]] \
        || fail "$label: --flush -> '${COMPREPLY[*]}'"

    # 9. Cross-check default completion list against `wan6-loopguard --help`.
    if [[ -n "$BIN" ]]; then
        local line tok flag
        local help_flags=()
        local help_set=" "
        while IFS= read -r line; do
            [[ "$line" == "  -"* ]] || continue
            local toks=()
            read -ra toks <<<"$line"
            for tok in "${toks[@]}"; do
                flag="${tok%,}"
                case "$flag" in
                    --[a-zA-Z0-9-]*|-[a-zA-Z])
                        help_flags+=("$flag")
                        help_set+="$flag "
                        ;;
                    *)
                        break
                        ;;
                esac
            done
        done < <("$BIN" --help)

        [[ ${#help_flags[@]} -gt 0 ]] || fail "$label: failed to parse options from $BIN --help"

        run_case "wan6-loopguard " wan6-loopguard ""
        for flag in "${help_flags[@]}"; do
            contains_reply "$flag" || fail "$label: option '$flag' from --help missing in completion"
        done
        for flag in "${COMPREPLY[@]}"; do
            [[ "$help_set" == *" $flag "* ]] \
                || fail "$label: completion option '$flag' not found in --help"
        done
    fi

    echo "completion test ($label): OK"
}

# shellcheck source=/dev/null
source "$COMPLETION"
run_suite "bare bash"

if [[ -r /usr/share/bash-completion/bash_completion ]]; then
    # shellcheck source=/dev/null
    source /usr/share/bash-completion/bash_completion
    # shellcheck source=/dev/null
    source "$COMPLETION"
    run_suite "with bash-completion"
fi
