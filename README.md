# Lab 03 — File Integrity Monitoring (FIM)

**Author:** Rakesh Rajbali · **Focus:** Host-based detection · **MITRE ATT&CK:** T1098.004, T1053.003, T1565, T1222

## Objective
Build a lightweight file integrity monitor in Python, similar in idea to Tripwire, OSSEC or Wazuh FIM. It takes a SHA-256 baseline of a server's files, then detects and ranks every change after a simulated intrusion.

## Environment
| Item | Value |
|---|---|
| Language | Python 3 (standard library only) |
| Target | `demo_server/`, a small fake Linux file tree built by `simulate.py` |
| Fingerprint | SHA-256 hash, file size and permission bits for every regular file |

## How to Run
```bash
python3 simulate.py                                                  # build tree, baseline it, simulate intrusion
python3 fim.py check demo_server --baseline baseline.json --json alerts.json
```
To use it on a real folder: `python3 fim.py baseline /etc --out etc.json`, then run `check` against it later, e.g. from cron. The script exits with code 1 when it finds a HIGH alert, so it can trigger other alerting.

## Detection Logic
| Change | Severity |
|---|---|
| Modified or deleted file on a sensitive path (`passwd`, `sudoers`, `authorized_keys`, `crontab`, `sshd_config`, …) | HIGH |
| New file with the executable bit set | HIGH |
| Permission change that makes a file world-writable | HIGH |
| Other modified or deleted files | MEDIUM |
| Other new files | LOW |

## Results
```
== FIM check: demo_server (8 files scanned, 6 changes)

[HIGH  ] MODIFIED    etc/crontab                  hash 1650765783b1 -> d74ad39000da, size 30 -> 66
[HIGH  ] MODIFIED    home/deploy/.ssh/authorized_keys hash b45adc9828cc -> 5e054781e200, size 41 -> 88
[HIGH  ] ADDED       tmp/.cache/update            new executable file
[HIGH  ] PERMISSIONS var/www/app.js               mode 0o644 -> 0o666
[MEDIUM] DELETED     opt/backup.sh
[MEDIUM] MODIFIED    var/www/index.html           hash c0d39a1de5bc -> 3176810f4a94, size 17 -> 35
```
The monitor caught all 6 simulated changes, with no false positives on the 3 files that weren't touched.

## Findings: Reconstructing the Intrusion
1. **SSH key persistence (T1098.004).** An unknown key was added to `deploy`'s `authorized_keys`, which ties back to the attacker IP in [Lab 01](https://github.com/rakeshr9611-afk/ssh-bruteforce-detection-lab).
2. **Cron persistence (T1053.003).** A new crontab line runs `/tmp/.cache/update` every 5 minutes.
3. **Dropped executable.** A new file with the executable bit set appeared in a hidden directory under `/tmp`.
4. **Web tampering (T1565).** `index.html` was changed, which is a sign of injected content.
5. **Weakened permissions (T1222).** `app.js` was made world-writable, so anyone could overwrite it later.
6. **Recovery sabotage.** `backup.sh` was deleted.

**Response:** isolate the host, remove the unknown key and the cron entry, keep `/tmp/.cache/update` for analysis, restore the web root and `backup.sh` from known-good copies, then take a new baseline.

## Limitations & Next Steps
- The baseline has to be stored somewhere the attacker can't reach (read-only media or a remote server), or the attacker could rewrite it.
- This scans on a schedule rather than in real time. Linux `inotify` or `auditd` could catch changes as they happen.
- Adding `mtime` and owner checks, and signing the baseline file, would make it harder to tamper with.

## What I Learned
Persistence almost always leaves file changes behind. Even a simple hash baseline turns those quiet changes into a clear timeline, as long as the baseline itself is protected.

## Repo Layout
```
fim.py          the monitor (baseline + check)
simulate.py     builds the demo server and simulates the intrusion
baseline.json   baseline from the demo run
report.txt      console report
alerts.json     machine-readable alerts
```
