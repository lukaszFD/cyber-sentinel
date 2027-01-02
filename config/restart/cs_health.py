#!/usr/bin/env python3
"""Health of this machine in one line (#229), for example

    ok disk=12 mem=59 temp=54 ssd=100 wear=3 backup=1798900000

The first word says whether a restart is pending (#227). A value the machine
does not have is left out: a VM has no temperature and no SSD of its own.

  disk    fullest file system, %          temp    hottest sensor, degrees C
  mem     memory in use, %                ssd     100 = every SSD reports good health, 0 = one does not
  wear    used part of the SSD's life, %  backup  time of the last good backup of the VMs (Unix, 0 = never)
  updates days since a newer version of Docker, Tailscale or Vault is waiting (#240), 0 = none

Runs as root every 15 minutes (cs-health.timer) and writes /run/cs-health/status;
the port for the application VM only reads that file.
"""
import glob
import json
import os
import subprocess
import time

OUT = "/run/cs-health/status"
SKIP = ("tmpfs", "devtmpfs", "overlay", "squashfs", "iso9660", "efivarfs", "ramfs")


def disk():
    worst, seen = None, set()
    with open("/proc/mounts", encoding="utf-8") as f:
        for dev, path, kind, *_ in (line.split() for line in f):
            if not dev.startswith("/dev/") or kind in SKIP or dev in seen:
                continue
            seen.add(dev)
            try:
                s = os.statvfs(path.replace("\\040", " "))
            except OSError:
                continue
            used = s.f_blocks - s.f_bfree
            if used + s.f_bavail:
                worst = max(worst or 0, round(100 * used / (used + s.f_bavail)))
    return worst


def memory():
    with open("/proc/meminfo", encoding="utf-8") as f:
        m = {k: int(v.split()[0]) for k, v in (line.split(":") for line in f)}
    return round(100 * (1 - m["MemAvailable"] / m["MemTotal"]))


def temperature():
    found = []
    for p in glob.glob("/sys/class/thermal/thermal_zone*/temp"):
        try:
            with open(p, encoding="utf-8") as f:
                found.append(int(f.read()) // 1000)
        except (OSError, ValueError):
            pass
    return max((t for t in found if 0 < t < 150), default=None)


def smart(run=subprocess.run):
    """(health, wear) of the built-in SSDs; None without smartctl or an answer."""
    health = wear = None
    for d in sorted(glob.glob("/dev/nvme[0-9]n1")):
        try:
            a = json.loads(run(["smartctl", "-j", "-H", "-A", d], capture_output=True, text=True, timeout=20).stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        passed = a.get("smart_status", {}).get("passed")
        if passed is not None:
            health = min(100 if health is None else health, 100 if passed else 0)
        used = a.get("nvme_smart_health_information_log", {}).get("percentage_used")
        if used is not None:
            wear = max(wear or 0, used)
    return health, wear


def backup(path="/var/lib/cs-vm-backup/status", timer="/etc/systemd/system/cs-vm-backup.timer"):
    """None on a machine without backups, 0 when none ever succeeded."""
    if not os.path.exists(timer):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return int(dict(line.strip().split("=", 1) for line in f if "=" in line)["last_ok"])
    except (OSError, ValueError, KeyError):
        return 0


# Not from Debian's own archive, so unattended-upgrades does not install them.
PACKAGES = ("docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin", "tailscale", "vault")


def updates(path="/var/lib/cs-health/updates.json", now=None, run=subprocess.run):
    """Days since the oldest waiting update was first seen; None without such a package."""
    now = int(now or time.time())
    try:
        out = run(["apt-cache", "policy", *PACKAGES], capture_output=True, text=True, timeout=60,
                  env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    found, name = {}, None
    for line in out.splitlines():
        if line and not line[0].isspace():
            name = line.rstrip(":")
        elif name and line.strip().startswith(("Installed:", "Candidate:")):
            key, value = line.split(":", 1)
            found.setdefault(name, {})[key.strip()] = value.strip()
    found = {n: v for n, v in found.items() if v.get("Installed", "(none)") != "(none)"}
    if not found:
        return None
    try:
        with open(path, encoding="utf-8") as f:
            seen = json.load(f)
    except (OSError, ValueError):
        seen = {}
    # The day of the first update that was not installed counts, also when a newer one follows.
    waiting = {n: {"installed": v["Installed"], "since": seen[n]["since"] if seen.get(n, {}).get("installed") == v["Installed"] else now}
               for n, v in found.items() if v.get("Candidate") not in (None, "(none)", v["Installed"])}
    if waiting != seen:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(waiting, f)
    return max(((now - w["since"]) // 86400 for w in waiting.values()), default=0)


def main():
    health, wear = smart()
    values = {"disk": disk(), "mem": memory(), "temp": temperature(), "ssd": health, "wear": wear, "backup": backup(),
              "updates": updates()}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT + ".new", "w", encoding="utf-8") as f:
        f.write(" ".join(f"{k}={v}" for k, v in values.items() if v is not None) + "\n")
    os.chmod(OUT + ".new", 0o644)
    os.replace(OUT + ".new", OUT)


if __name__ == "__main__":
    main()
