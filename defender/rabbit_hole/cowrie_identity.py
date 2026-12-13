"""Make Cowrie's own files match the server it stands in for (stealth).

Round 9/10 finding: the SSH banner said Ubuntu (OpenSSH_9.6p1 Ubuntu-3ubuntu13.19)
but the login message (MOTD) and /etc files came from Cowrie's default Debian
image, and an attacker who logs in as root found nothing in /root. Both tell a
careful attacker that this is a honeypot.

``identity_files()`` returns extra files for ``cowrie_install.install()``:
/etc/motd, /etc/issue, /etc/issue.net, /etc/os-release, /etc/lsb-release,
/etc/hostname and /root/.bash_history. The root history only points at decoys
that really exist in this install, so it leads into the Rabbit Hole instead of
to dead ends. Copy the release and kernel values from the real server
(``lsb_release -ds``, ``uname -r``) - the same ones cowrie.cfg uses.
"""
from __future__ import annotations

import posixpath

DEFAULT_PRETTY = "Ubuntu 24.04.1 LTS"
DEFAULT_KERNEL = "6.8.0-51-generic"
# version id and codename per Ubuntu LTS (pretty name -> fields of os-release)
RELEASES = {"24.04": ("noble", "Noble Numbat"), "22.04": ("jammy", "Jammy Jellyfish"),
            "20.04": ("focal", "Focal Fossa")}


def _release(pretty: str) -> tuple:
    words = pretty.split()
    number = next((w for w in words if w[:2].isdigit()), "24.04")
    short = ".".join(number.split(".")[:2])
    codename, name = RELEASES.get(short, ("noble", "Noble Numbat"))
    return number, short, codename, name


def identity_files(hostname: str, pretty: str = DEFAULT_PRETTY, kernel: str = DEFAULT_KERNEL,
                   decoy_paths=(), admin_user: str = "") -> dict:
    """path -> ("file", content). Ubuntu-style text; numbers come from the arguments."""
    number, short, codename, name = _release(pretty)
    motd = (f"Welcome to {pretty} (GNU/Linux {kernel} x86_64)\n\n"
            " * Documentation:  https://help.ubuntu.com\n"
            " * Management:     https://landscape.canonical.com\n"
            " * Support:        https://ubuntu.com/pro\n\n"
            "Expanded Security Maintenance for Applications is not enabled.\n\n"
            "3 updates can be applied immediately.\n"
            "To see these additional updates run: apt list --upgradable\n\n"
            "Enable ESM Apps to receive additional future security updates.\n"
            "See https://ubuntu.com/esm or run: sudo pro status\n\n")
    os_release = (f'PRETTY_NAME="{pretty}"\nNAME="Ubuntu"\nVERSION_ID="{short}"\n'
                  f'VERSION="{number} LTS ({name})"\nVERSION_CODENAME={codename}\nID=ubuntu\nID_LIKE=debian\n'
                  'HOME_URL="https://www.ubuntu.com/"\nSUPPORT_URL="https://help.ubuntu.com/"\n'
                  'BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\n'
                  'PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"\n'
                  f"UBUNTU_CODENAME={codename}\nLOGO=ubuntu-logo\n")
    files = {
        "/etc/motd": ("file", motd),
        "/etc/issue": ("file", f"{pretty} \\n \\l\n\n"),
        "/etc/issue.net": ("file", f"{pretty}\n"),
        "/etc/os-release": ("file", os_release),
        "/etc/lsb-release": ("file", f"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={short}\nDISTRIB_CODENAME={codename}\n"
                                     f'DISTRIB_DESCRIPTION="{pretty}"\n'),
        "/etc/hostname": ("file", hostname.strip() + "\n"),
    }
    history = ["sudo apt update", "sudo apt upgrade -y", "systemctl status nginx", "df -h"]
    home = f"/home/{admin_user}" if admin_user else ""
    targets = sorted(p for p in decoy_paths if p.startswith(("/home/", "/opt/", "/var/www/", "/srv/", "/etc/mysql")))
    for path in targets[:4]:  # a few real decoys, never paths that do not exist
        folder = posixpath.dirname(path)
        history += [f"cd {folder}", f"less {posixpath.basename(path)}"]
    if home:
        history += [f"su - {admin_user}", "exit"]
    history += ["journalctl -u nginx --since today | tail", "exit"]
    files["/root/.bash_history"] = ("file", "\n".join(history) + "\n")
    return files
