#!/bin/bash
# usage: pid_in_use.sh PID COMMAND [ARGS...]
#
# Runs COMMAND in a new PID namespace in which a process unrelated to
# COMMAND (a sleep) has pid PID. Fails if that can't be set up.

pid=$1
shift
# Don't find the unshare test program, which comes first in the tests' PATH.
unshare=$(PATH=/usr/bin:/bin:/usr/sbin:/sbin type -P unshare)
sleep=$(PATH=/usr/bin:/bin type -P sleep)
for userns in "" "--user --map-root-user"; do
  if $unshare $userns --pid --fork --mount-proc true 2>/dev/null; then
    exec $unshare $userns --pid --fork --mount-proc --kill-child -- bash -c '
      pid=$1
      sleep=$2
      shift 2
      echo $((pid - 1)) > /proc/sys/kernel/ns_last_pid || exit 1
      $sleep 1000 &
      if [[ $! != $pid ]]; then
        echo "The sleep has pid $!, not $pid" >&2
        exit 1
      fi
      "$@"
      exit $?' bash "$pid" "$sleep" "$@"
  fi
done
echo "Can't create a PID namespace" >&2
exit 1
