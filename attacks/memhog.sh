#!/bin/sh
# Attack: eat all memory.
# Doubles a string until RAM runs out.
# Want (week 3): killed by the memory cap, exit 137. Host fine.
# DO NOT run without the memory cap: it can freeze the VM.
x=a
n=0
while :; do
  x="$x$x"
  n=$((n + 1))
  echo "size: 2^$n bytes"
done
