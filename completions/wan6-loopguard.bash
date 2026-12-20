# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Iustin Pop
#
# Bash completion for wan6-loopguard(8).
# shellcheck shell=bash

_wan6_loopguard() {
    local cur prev words cword split=false
    if declare -F _init_completion >/dev/null 2>&1; then
        _init_completion -s || return
    else
        COMPREPLY=()
        cur="${COMP_WORDS[COMP_CWORD]}"
        prev=""
        if (( COMP_CWORD > 0 )); then
            prev="${COMP_WORDS[COMP_CWORD-1]}"
        fi
        words=("${COMP_WORDS[@]}")
        cword=$COMP_CWORD
        if [[ "$prev" == "=" && $COMP_CWORD -ge 2 ]]; then
            prev="${COMP_WORDS[COMP_CWORD-2]}"
            split=true
        elif [[ "$cur" == --*=* ]]; then
            prev="${cur%%=*}"
            cur="${cur#*=}"
            split=true
        fi
    fi

    case "$prev" in
        -i|--interface)
            local iface ifaces=()
            for iface in /sys/class/net/*; do
                [[ -e "$iface" ]] || continue
                ifaces+=("${iface##*/}")
            done
            if (( ${#ifaces[@]} > 0 )); then
                mapfile -t COMPREPLY < <(compgen -W "${ifaces[*]}" -- "$cur")
            fi
            return
            ;;
        -t|--type)
            mapfile -t COMPREPLY < <(compgen -W "blackhole unreachable" -- "$cur")
            return
            ;;
        --color)
            mapfile -t COMPREPLY < <(compgen -W "auto always never" -- "$cur")
            return
            ;;
        -p|--proto)
            local f id name protos=()
            for f in /usr/share/iproute2/rt_protos.d/*.conf /etc/iproute2/rt_protos.d/*.conf; do
                [[ -r "$f" ]] || continue
                while read -r id name _; do
                    [[ -z "$id" || "$id" == \#* ]] && continue
                    name="${name%%#*}"
                    [[ -z "$name" ]] && continue
                    case "$name" in
                        unspec|redirect|kernel|boot|static|gated|ra|mrt|zebra|bird|\
                        dnrouted|xorp|ntk|dhcp|mrouted|keepalived|babel|ovn|openr|\
                        bgp|isis|ospf|rip|eigrp)
                            continue
                            ;;
                    esac
                    protos+=("$name")
                done <"$f"
            done
            if (( ${#protos[@]} > 0 )); then
                mapfile -t COMPREPLY < <(compgen -W "${protos[*]}" -- "$cur")
            fi
            return
            ;;
        -m|--metric)
            return
            ;;
    esac

    [[ "$split" == true ]] && return

    local mode="" i
    for (( i = 1; i < cword; i++ )); do
        case "${words[i]}" in
            --diagnose) mode="diagnose" ;;
            --flush)    mode="flush" ;;
        esac
    done

    local opts
    case "$mode" in
        diagnose)
            opts="-i --interface -m --metric -p --proto --color -h --help -V --version"
            ;;
        flush)
            opts="-p --proto -n --dry-run -h --help -V --version"
            ;;
        *)
            opts="-i --interface -t --type -m --metric -p --proto -n --dry-run -f --force -v --verbose --flush-on-exit --diagnose --flush --color -h --help -V --version"
            ;;
    esac

    mapfile -t COMPREPLY < <(compgen -W "$opts" -- "$cur")
}

complete -F _wan6_loopguard wan6-loopguard
