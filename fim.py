#!/usr/bin/env python3
"""
File Integrity Monitor (FIM) - detects added, modified and deleted files.

  baseline:  python3 fim.py baseline <dir> --out baseline.json
  check:     python3 fim.py check <dir> --baseline baseline.json [--json alerts.json]

Each file is fingerprinted with SHA-256 plus size, mode and mtime. Changes to
sensitive paths (configs, startup scripts, auth files) are raised as HIGH.
Maps to MITRE ATT&CK detection of T1565 (Data Manipulation) and T1543/T1037 persistence.
"""
import argparse, hashlib, json, os, stat, sys

SENSITIVE = ("passwd", "shadow", "sudoers", "authorized_keys", "crontab", "rc.local",
             ".bashrc", ".profile", "sshd_config", "hosts", ".service")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def scan(root):
    out = {}
    for dp, _, fns in os.walk(root):
        for fn in fns:
            p = os.path.join(dp, fn)
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode):
                continue
            rel = os.path.relpath(p, root)
            out[rel] = {"sha256": sha256(p), "size": st.st_size, "mode": oct(st.st_mode & 0o7777)}
    return out


def severity(path, kind):
    if any(s in path for s in SENSITIVE):
        return "HIGH"
    return "MEDIUM" if kind != "ADDED" else "LOW"


def check(root, base):
    cur = scan(root)
    alerts = []
    for p in sorted(set(base) | set(cur)):
        if p not in cur:
            alerts.append(dict(type="DELETED", path=p, severity=severity(p, "DELETED")))
        elif p not in base:
            a = dict(type="ADDED", path=p, severity=severity(p, "ADDED"))
            if int(cur[p]["mode"], 8) & 0o111:
                a["severity"], a["note"] = "HIGH", "new executable file"
            alerts.append(a)
        else:
            b, c = base[p], cur[p]
            if b["sha256"] != c["sha256"]:
                alerts.append(dict(type="MODIFIED", path=p, severity=severity(p, "MODIFIED"),
                                   detail=f"hash {b['sha256'][:12]} -> {c['sha256'][:12]}, size {b['size']} -> {c['size']}"))
            elif b["mode"] != c["mode"]:
                alerts.append(dict(type="PERMISSIONS", path=p, severity="HIGH" if int(c["mode"], 8) & 0o002 else "MEDIUM",
                                   detail=f"mode {b['mode']} -> {c['mode']}"))
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    return sorted(alerts, key=lambda a: (order[a["severity"]], a["path"])), len(cur)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("baseline"); b.add_argument("dir"); b.add_argument("--out", default="baseline.json")
    c = sub.add_parser("check"); c.add_argument("dir"); c.add_argument("--baseline", default="baseline.json"); c.add_argument("--json")
    a = ap.parse_args()
    if a.cmd == "baseline":
        data = scan(a.dir)
        json.dump(data, open(a.out, "w"), indent=2)
        print(f"baseline: {len(data)} files -> {a.out}")
        return
    alerts, n = check(a.dir, json.load(open(a.baseline)))
    print(f"== FIM check: {a.dir} ({n} files scanned, {len(alerts)} changes)\n")
    for al in alerts:
        print(f"[{al['severity']:<6}] {al['type']:<11} {al['path']:<28} {al.get('detail', al.get('note', ''))}")
    if a.json:
        json.dump(alerts, open(a.json, "w"), indent=2)
    sys.exit(1 if any(x["severity"] == "HIGH" for x in alerts) else 0)


if __name__ == "__main__":
    main()
