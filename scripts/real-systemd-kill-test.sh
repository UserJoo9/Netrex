#!/bin/bash
# Reproduce the in-app update kill on a REAL systemd box, and prove the fix.
#
# Run this as root inside a real systemd guest (a VM or a container with systemd
# as PID 1). It does not touch the Netrex install: it builds a throwaway unit
# whose cgroup stands in for the gateway service, then does exactly what the
# updater used to do and what it does now.
#
#   1. OLD: `systemd-run --wait` started from INSIDE the service's cgroup — the
#      waiter client is in the cgroup that `systemctl stop` SIGTERMs, so it dies
#      with signal 15 and nothing reports the install (the 0.7.0 report:
#      "Install failed: the installer was interrupted (signal 15)").
#   2. NEW: `systemd-run --no-block` started from the same place — the client
#      returns 0 at once, the transient unit lives in its own cgroup, survives
#      the service stop and reports Result=success for the reconcile to read.
#
# Expected output on a healthy systemd box:
#   pid1=systemd
#   cgroup=/system.slice/harness.service
#   old_install_finished=yes        <- the install itself continued ...
#   (no old_client_rc line)         <- ... but the waiter died and never reported
#   new_client_rc=0                 <- the fix returns immediately
#   new_install_finished=yes
#   success / inactive
set -u

echo "pid1=$(cat /proc/1/comm)"

cat > /etc/systemd/system/harness.service <<'EOF'
[Unit]
Description=harness
[Service]
Type=simple
ExecStart=/bin/sleep 600
EOF
systemctl daemon-reload
systemctl start harness.service
CG=$(systemctl show -p ControlGroup --value harness.service)
echo "cgroup=$CG"
rm -f /tmp/w1 /tmp/w2

# 1. the old design
systemctl start harness.service
( sleep 3; systemctl stop harness.service ) >/dev/null 2>&1 &
sh -c "echo \$\$ > /sys/fs/cgroup${CG}/cgroup.procs; systemd-run --unit=inst-old --wait --property=Type=oneshot sh -c 'sleep 4; echo ok > /tmp/w1'; echo old_client_rc=\$?" 2>&1 | tail -2
wait
sleep 3
echo "old_install_finished=$([ -f /tmp/w1 ] && echo yes || echo no)"
systemctl reset-failed inst-old 2>/dev/null

# 2. the fix
systemctl start harness.service
( sleep 3; systemctl stop harness.service ) >/dev/null 2>&1 &
sh -c "echo \$\$ > /sys/fs/cgroup${CG}/cgroup.procs; systemd-run --unit=inst-new --no-block --property=Type=oneshot sh -c 'sleep 4; echo ok > /tmp/w2'; echo new_client_rc=\$?" 2>&1 | tail -2
wait
sleep 3
echo "new_install_finished=$([ -f /tmp/w2 ] && echo yes || echo no)"
systemctl show -p ActiveState,Result --value inst-new
systemctl stop harness.service 2>/dev/null
echo DONE
