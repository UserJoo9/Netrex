# Driving Netrex in a real systemd guest

The panel's update path cannot be proven by unit tests alone: it depends on
systemd stopping the service *while* the package is being installed. This is
the harness used to drive 0.7.1 → 0.7.3 end to end, on a real systemd box, with
no root on the host and no KVM.

## What it needs

* a Linux host with `curl`, `dpkg-deb`, `python3`, `ssh` (all user-level)
* about 1 GB of disk and 1.5 GB of RAM
* internet once, to fetch QEMU and a cloud image

## 1. QEMU without root

```bash
# a private root with qemu-system-x86 and its libraries, from Ubuntu debs
mkdir -p /tmp/qroot && cd /tmp/qroot
# (the resolver in this repo's history fetched Packages.gz for jammy and
#  extracted the Depends closure of qemu-system-x86/qemu-system-common)
export LD_LIBRARY_PATH=$(find /tmp/qroot/root/usr/lib -name '*.so*' -printf '%h\n' | sort -u | tr '\n' ':')
export QEMU_MODULE_DIR=/tmp/qroot/root/usr/lib/x86_64-linux-gnu/qemu
/tmp/qroot/root/usr/bin/qemu-system-x86_64 --version
```

## 2. A Debian guest with a login, no ISO tools

```bash
curl -L -o deb12.qcow2 https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2
ssh-keygen -t ed25519 -N '' -f /tmp/id_test
mkdir -p /tmp/seed && cd /tmp/seed
cat > user-data <<'YML'
#cloud-config
ssh_pwauth: true
disable_root: false
ssh_authorized_keys: [ <contents of /tmp/id_test.pub> ]
chpasswd: { expire: false, users: [ {name: root, password: netrex-test-1, type: text} ] }
YML
echo 'instance-id: netrex-test-1' > meta-data
python3 -m http.server 8000 &          # also serves the .deb and scripts to the guest
```

cloud-init is pointed at that HTTP server through the **SMBIOS serial**, so no
seed ISO and no mkisofs/mtools are needed:

```bash
setsid nohup /tmp/qroot/root/usr/bin/qemu-system-x86_64 -accel tcg -m 512 -smp 2 \
  -nographic -vga none -drive file=/tmp/vm.qcow2,if=virtio,cache=unsafe \
  -netdev user,id=n,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n \
  -smbios 'type=1,serial=ds=nocloud-net;s=http://10.0.2.2:8000/' \
  -L /tmp/fw > /tmp/vm.log 2>&1 &
```

`setsid` matters: the guest then survives between commands, so each step does
not pay a fresh boot. Boot to SSH is ~45 s under TCG.

## 3. Install the package

```bash
scp -P 2222 netrex_<ver>_all.deb root@127.0.0.1:/opt/n.deb     # or wget from 10.0.2.2:8000
ssh -p 2222 root@127.0.0.1 'apt-get update && apt-get install -y ppp dnsmasq nftables python3-venv python3-pip && dpkg -i /opt/n.deb'
```

The package's own post-install does the rest (venv, unit, service). Under TCG
`pip` takes several minutes; run it with `nohup … &` in the guest and poll.

## 4. Drive the update

```bash
# the update guard protects a box whose LAN it cannot verify; a guest with no
# LAN is rolled back to the previous version (reason: lan-down), so disarm it
rm -f /var/lib/quota-gateway/rollback/pending/armed
systemctl stop netrex-update-deadman.timer

curl -s -c /tmp/cj -X POST http://127.0.0.1:8080/api/login -H 'Content-Type: application/json' -d '{"password":"admin"}'
curl -s -b /tmp/cj -H 'X-QM-CSRF: 1' -X POST http://127.0.0.1:8080/api/updates/check
curl -s -b /tmp/cj -H 'X-QM-CSRF: 1' -X POST http://127.0.0.1:8080/api/updates/install
# then poll /api/updates: installing -> installed, last_attempt.result = success
```

The service stopping mid-install is expected; the journal shows it:

```bash
journalctl -u netrex --since '-10min' | grep -E 'Stopping|Started'
```

## What this harness does not cover

Real hardware: a real LAN, a real ISP, the update guard's rollback path on a
box whose LAN is healthy, and the time a real laptop takes to come back. Those
still need his box.
