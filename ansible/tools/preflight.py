#!/usr/bin/env python3
# ============================================================
# Cyber Sentinel — checks before a deploy (#67)
# ============================================================
# Run by playbook 00_0_preflight.yml on the control machine, before any host
# is changed; also runs on its own:
#
#   ansible/tools/preflight.py --platform linux/amd64
#
#   1. Trivy: every image of group_vars/all/images.yml (cs_images and
#      cs_base_images) by digest, for the platform of the target, and the
#      Python requirements of our own images. A finding of the severity
#      --fail-on that has a fix and is not in ansible/.trivyignore-images.yaml
#      stops the deploy; HIGH is only reported.
#   2. Unit tests: pytest in a venv under ansible/.preflight/ (hash-pinned,
#      like CI). A failure stops the deploy.
#
# Reports: ansible/.preflight/<image>-<arch>.json (git-ignored).
# Exit code: 0 = go, 1 = stop, 2 = a check could not run.
# ============================================================
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import venv
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def images(path):
    """{name: ref}. Base images that several services share are listed once."""
    found = re.findall(r'^\s+([a-z0-9_]+):\s+"([^"]+@sha256:[0-9a-f]{64})"', path.read_text(), re.M)
    if not found:
        raise SystemExit(f"no images found in {path}")
    refs = {}
    for name, ref in found:
        refs.setdefault(ref, name)
    return {name: ref for ref, name in refs.items()}


def trivy(args, report):
    cmd = ["trivy", *args, "--quiet", "--format", "json", "--output", str(report), "--scanners", "vuln",
           "--severity", "HIGH,CRITICAL", "--ignore-unfixed", "--ignorefile", str(REPO / "ansible/.trivyignore-images.yaml")]
    r = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if r.returncode:
        return None, (r.stderr.strip().splitlines() or ["trivy failed"])[-1][:300]
    found = [v for res in json.loads(report.read_text()).get("Results") or [] for v in res.get("Vulnerabilities") or []]
    return found, None


def scan(out, images_file, platforms, fail_on):
    if not shutil.which("trivy"):
        print("Trivy is not installed on this machine (brew install trivy).")
        return 2
    # The images are public: an empty Docker config, so a login helper that is
    # missing or locked on this machine does not get in the way.
    (out / "docker").mkdir(exist_ok=True)
    os.environ["DOCKER_CONFIG"] = str(out / "docker")
    # One database download, then parallel scans that each keep their cache in memory.
    r = subprocess.run(["trivy", "image", "--download-db-only", "--quiet"], capture_output=True, text=True, check=False)
    if r.returncode:
        print(f"Trivy database: {r.stderr.strip()[-300:]}")
        return 2
    jobs = [(f"{name} ({p.split('/')[1]})", ["image", "--cache-backend", "memory", "--skip-db-update", "--image-src", "remote",
                                             "--platform", p, ref], out / f"{name}-{p.split('/')[1]}.json")
            for name, ref in images(images_file).items() for p in platforms]
    jobs.append(("own requirements", ["fs", "--cache-backend", "memory", "--skip-db-update", str(REPO / "config")], out / "requirements.json"))
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda j: (j[0], *trivy(j[1], j[2])), jobs))
    stop = broken = 0
    print(f"{'image':34}{'critical':>9}{'high':>6}   fixed in")
    for name, found, err in results:
        if err:
            broken += 1
            print(f"{name:34}  could not be scanned: {err}")
            continue
        n = {s: sum(v["Severity"] == s for v in found) for s in ("CRITICAL", "HIGH")}
        stop += sum(n[s] for s in fail_on)
        worst = sorted({f"{v['VulnerabilityID']} {v['PkgName']} {v.get('FixedVersion', '?').split(',')[0]}"
                        for v in found if v["Severity"] in fail_on})
        print(f"{name:34}{n['CRITICAL']:>9}{n['HIGH']:>6}   {'; '.join(worst[:3])}{' …' if len(worst) > 3 else ''}")
    if stop:
        print(f"STOP: {stop} finding(s) of severity {', '.join(fail_on)} with a fix. Update the image, or accept the "
              "finding in ansible/.trivyignore-images.yaml with a reason.")
    return 1 if stop else 2 if broken else 0


def unit_tests(out, tests):
    req = REPO / "tests" / "requirements.txt"
    env = out / "venv"
    stamp = env / ".requirements"
    want = hashlib.sha256(req.read_bytes()).hexdigest()
    if not stamp.exists() or stamp.read_text() != want:
        venv.create(env, with_pip=True, clear=True)
        subprocess.run([env / "bin/pip", "install", "--quiet", "--disable-pip-version-check", "--no-deps", "--require-hashes", "-r", req], check=True)
        stamp.write_text(want)
    r = subprocess.run([env / "bin/python", "-m", "pytest", "-q", "-p", "no:cacheprovider", *tests], cwd=REPO,
                       capture_output=True, text=True, check=False)
    print("\n".join((r.stdout + r.stderr).strip().splitlines()[-(3 if r.returncode == 0 else 40):]))
    if r.returncode:
        print("STOP: unit tests failed.")
    return 1 if r.returncode else 0


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--platform", action="append", required=True, help="linux/amd64 or linux/arm64, repeatable")
    p.add_argument("--fail-on", default="CRITICAL", help="severities that stop the deploy, comma-separated")
    p.add_argument("--images", type=Path, default=REPO / "ansible/group_vars/all/images.yml")
    p.add_argument("--tests", nargs="*", default=[], help="pytest paths (default: pytest.ini)")
    p.add_argument("--out", type=Path, default=REPO / "ansible/.preflight")
    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(1) as pool:    # the tests run while the images are scanned
        tests = pool.submit(unit_tests, a.out, a.tests)
        codes = [scan(a.out, a.images, sorted(set(a.platform)), a.fail_on.upper().split(","))]
        test_code = tests.result()
        codes.append(test_code)
    print("PREFLIGHT " + ("OK" if not any(codes) else "FAILED"))
    return 1 if 1 in codes else max(codes)


if __name__ == "__main__":
    sys.exit(main())
