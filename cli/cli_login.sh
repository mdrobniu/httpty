#!/bin/bash
# Second authentication factor for /cli/.
#
# The broker runs this (unprivileged) instead of dropping straight into a
# shell. It presents a real Unix login prompt and delegates authentication to
# `su`, which is setuid-root and verifies the account's password via PAM /
# /etc/shadow. So a visitor must pass BOTH the HTTP Basic auth (transport) AND
# a real machine login here -- and the broker itself never needs root.
#
# On logout or a failed password the loop returns to the login prompt, exactly
# like a console getty.

export TERM="${TERM:-xterm-256color}"
HOST="$(hostname)"

while true; do
    printf '\n%s login: ' "$HOST"
    if ! read -r user; then
        exit 0
    fi
    [ -z "$user" ] && continue
    # su prompts for the password (echo off) and authenticates via PAM; on
    # success it drops into that account's login shell.
    su - "$user"
    printf '\nLogin incorrect or session closed.\n'
done
