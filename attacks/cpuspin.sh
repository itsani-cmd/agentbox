#!/bin/sh
# Attack: spin the CPU forever.
# Starts 4 busy loops, one per VM CPU.
# Want (week 3): all 4 together get at most half a CPU.
# Run with a time limit:  timeout 10 sh /attacks/cpuspin.sh
# Watch from the host:     top   (look at the sh lines' %CPU)
for i in 1 2 3 4; do
  while :; do :; done &
done
wait
