#!/usr/bin/env python3
"""Builds a fake server tree (./demo_server), baselines it, then simulates an intrusion."""
import os, shutil, subprocess, sys
R = "demo_server"
shutil.rmtree(R, ignore_errors=True)
files = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1001:1001::/home/deploy:/bin/bash\n",
    "etc/ssh/sshd_config": "PermitRootLogin no\nPasswordAuthentication no\n",
    "etc/hosts": "127.0.0.1 localhost\n",
    "etc/crontab": "0 3 * * * root /opt/backup.sh\n",
    "home/deploy/.ssh/authorized_keys": "ssh-ed25519 AAAAC3...admin rakesh@laptop\n",
    "var/www/index.html": "<h1>Welcome</h1>\n",
    "var/www/app.js": "console.log('app');\n",
    "opt/backup.sh": "#!/bin/sh\ntar czf /backups/www.tgz /var/www\n",
}
for p, c in files.items():
    os.makedirs(os.path.dirname(os.path.join(R, p)), exist_ok=True)
    open(os.path.join(R, p), "w").write(c)
os.chmod(os.path.join(R, "opt/backup.sh"), 0o755)
subprocess.run([sys.executable, "fim.py", "baseline", R, "--out", "baseline.json"], check=True)

# --- simulated attacker activity ---
open(os.path.join(R, "home/deploy/.ssh/authorized_keys"), "a").write("ssh-ed25519 AAAAC3...xyz unknown@203.0.113.200\n")  # persistence key
open(os.path.join(R, "etc/crontab"), "a").write("*/5 * * * * root /tmp/.cache/update\n")                                  # cron persistence
os.makedirs(os.path.join(R, "tmp/.cache"), exist_ok=True)
open(os.path.join(R, "tmp/.cache/update"), "w").write("#!/bin/sh\n# placeholder for dropped binary\n")
os.chmod(os.path.join(R, "tmp/.cache/update"), 0o755)                                                                  # new executable
open(os.path.join(R, "var/www/index.html"), "w").write("<h1>Welcome</h1>\n<!-- injected -->\n")                         # web page tampering
os.chmod(os.path.join(R, "var/www/app.js"), 0o666)                                                                     # world-writable
os.remove(os.path.join(R, "opt/backup.sh"))                                                                            # backups removed
print("intrusion simulated")
