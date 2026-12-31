#!/bin/sh
# cspell:ignore ASKPASS
# SSH_ASKPASS for sshPassword() in console.ts: the password is only in the
# environment of that one ssh process.
printf '%s\n' "$LAB_ASK"
