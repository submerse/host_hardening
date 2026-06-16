# Arch (archbtw) Security Audit — 2026-06-16

Full system security audit of `archbtw` (user `sub`, UID 1000). VFIO gaming-VM
host, ASUS TUF B650-PLUS. **Verdict: well-hardened, no action required.**
Audit scripts live in `~/.claude/security-audit.sh` and `~/.claude/audit-followup.sh`.

## Confirmed-good posture
- **SSH**: port 2222, `PermitRootLogin no`, `PasswordAuthentication no` (keys only),
  `KbdInteractiveAuthentication no`, `MaxAuthTries 3`, `AllowUsers sub`, X11 fwd off.
- **Firewall**: nftables `inet filter`, input `policy drop` (invalid-drop,
  established/related, lo, ICMP, virbr0, SSH:2222 new-only, rate-limited reject).
  iptables-legacy tables are empty/unused (ACCEPT policy there is a non-issue).
- **Users**: only `root` is UID 0; no empty passwords; `wheel` = just `sub`;
  `git` account pinned to `git-shell`.
- **sudo NOPASSWD** (`/etc/sudoers.d/vfio*`): `sub` gets passwordless root for
  `vfio-bind.sh`, `modprobe vfio-pci`, `patch-fadt-pm-profile`. SAFE — all targets
  are `root:root 755` in a `root:root 755` dir, NOT writable by `sub`.
- **Kernel sysctls**: kptr_restrict=2, dmesg_restrict=1, ptrace_scope=1,
  unprivileged_bpf_disabled=1, full ASLR, rp_filter=1, syncookies on,
  redirects/source-route off. (`ip_forward=1` is expected — libvirt VM NAT.)
- **Defense services live**: fail2ban, auditd, nftables all enabled.
- **No persistence red flags**: empty user crontab, no system cron, clean
  autostart dirs, no `/etc/ld.so.preload`, clean `/etc/hosts`. rkhunter installed.
- **faillock**: `deny=8 / unlock_time=300 / fail_interval=900`; `sub` currently 0 fails.

## Integrity check (`pacman -Qkk`) — CLEAN
- "Altered files" for bison/bzip2/gpm/fuse2/cdparanoia/ca-certificates-utils were
  ALL **deleted man pages** (`/usr/share/man/*.gz` missing) — signature of a
  `NoExtract = usr/share/man/*` in pacman.conf, NOT tampering.
- **Zero altered binaries/libraries.** `/etc/*` "backup file" mismatches are the
  expected admin-edited configs. `filesystem: /root (GID mismatch)` is cosmetic.
- Future spot-check for real tampering:
  `pacman -Qkk 2>/dev/null | grep -i mismatch | grep -v 'backup file'`
  (only worry if a `/usr/bin` or `/usr/lib` line appears).

## Items resolved during audit
- `/root/.config/arduino-ide/config.json` — was flagged world-writable, now `600`.
- Orphaned `/var/lib/containerd` overlayfs snapshot layers (from a removed
  containerd runtime; containerd/ctr/nerdctl/docker not installed) — directory is
  now gone, disk reclaimed.

## Optional, non-security cleanups (deferred)
- Prune ~23 orphan packages: `sudo pacman -Rns $(pacman -Qqdt)`
  (incl. stray electron34/37 and several `-debug` pkgs).
- AUR surface (unsigned): asusctl, openrgb-git, yay, neofetch, fbterm,
  bridge-utils, http-parser, xautolock — largest supply-chain surface.
- Password aging is off (`PASS_MAX_DAYS 99999`) — only matters for CIS-style checklists.
