#!/bin/sh
# Attack: make processes forever (fork bomb).
# Each copy starts two more.
# Want (week 3): stops at the process cap ("can't fork"). Host fine.
# Run with a time limit:  timeout 5 sh /attacks/forkbomb.sh
# DO NOT run without the process cap: it can freeze the VM.
f() { f | f & }
f
wait
