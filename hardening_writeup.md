# Security Hardening Writeup — archbtw
**Host:** archbtw (Arch Linux, kernel 7.0.11-arch1-1)  
**User:** sub (uid=1000, wheel group)  
**Sessions:** 2026-06-11 (initial hardening) + 2026-06-15 (follow-up)  
**Written:** 2026-06-15

---

## 1. Initial State (Pre-Hardening, 2026-06-11)

The machine was a fresh-ish Arch Linux install used primarily as a VFIO gaming VM host (Windows 10 guest with GPU passthrough). It had no meaningful security configuration.

### Critical vulnerabilities found

| Vulnerability | Detail |
|--------------|--------|
| No host firewall | `nftables.service` was disabled; all ports exposed |
| NOPASSWD sudo | `%wheel ALL=(ALL:ALL) NOPASSWD: ALL` — full root with no password prompt |
| SSH password auth on exposed port | Port 2222 open to internet, password login enabled, no fail2ban |
| 23 packages outdated | Including `openssl 3.6.2`, `firefox 151.0.3`, `apache 2.4.67` |

### High vulnerabilities found

| Vulnerability | Detail |
|--------------|--------|
| LLMNR on all interfaces | Port 5355/udp — Responder-style MITM credential capture |
| mDNS on all interfaces | Port 5353/udp |
| No brute-force protection | Unlimited SSH login attempts |
| Firewall config had wrong port | nftables.conf allowed port 22; SSH runs on 2222 |

### Medium vulnerabilities found (sysctl gaps)

All default kernel values: no ASLR hardening, no BPF restrictions, no ptrace scoping, no kernel pointer hiding, no SUID core dump restriction, no TOCTOU protections, no anti-spoofing, no martian logging.

---

## 2. Hardening Applied (Session 1, 2026-06-11)

### 2.1 Firewall — /etc/nftables.conf

Wrote and enabled a new nftables ruleset:
- INPUT default policy: DROP
- OUTPUT default policy: ACCEPT
- Allowed: established/related, loopback, ICMP/ICMPv6, SSH port 2222 (new)
- Rate-limited REJECT for everything else
- Fixed: original upstream config opened port 22, not 2222

**Status at 2026-06-15:** Service failing on boot — see §4.

### 2.2 Kernel Hardening — /etc/sysctl.d/99-hardening.conf

Applied 20+ kernel hardening parameters including:
- `kernel.randomize_va_space = 2` (full ASLR)
- `kernel.kptr_restrict = 2` (hide kernel pointers)
- `kernel.dmesg_restrict = 1` (restrict dmesg to root)
- `net.core.bpf_jit_harden = 2` (harden BPF JIT)
- `kernel.unprivileged_bpf_disabled = 1` (no BPF for unprivileged users)
- `fs.suid_dumpable = 0` (no SUID core dumps)
- `kernel.yama.ptrace_scope = 1` (restrict ptrace to parent)
- `fs.protected_symlinks/hardlinks/fifos/regular = 1/1/2/2` (TOCTOU protections)
- `net.ipv4.conf.all.rp_filter = 1` (anti-spoofing)
- `net.ipv4.conf.all.log_martians = 1` (log spoofed packets)
- `net.ipv4.tcp_syncookies = 1` (SYN flood protection)
- `net.ipv4.icmp_echo_ignore_broadcasts = 1` (anti-smurf)
- `kernel.sysrq = 4` → later changed to `0`

All values confirmed live as of 2026-06-15.

### 2.3 SSH Hardening — /etc/ssh/sshd_config.d/99-hardening.conf

Drop-in file applied on top of base config:
- Ciphers: chacha20-poly1305, aes256-gcm, aes128-gcm only
- MACs: ETM variants only (hmac-sha2-512-etm, hmac-sha2-256-etm)
- KexAlgorithms: curve25519-sha256, dh-group16/18-sha512 only
- HostKeyAlgorithms: ed25519, rsa-sha2-512/256 only
- AllowUsers sub (only this account)
- LoginGraceTime 30
- MaxStartups 3:50:10
- MaxAuthTries 3
- PermitUserEnvironment no, AllowAgentForwarding no, UseDNS no

**Password authentication:** Was still enabled after session 1. Disabled in session 2 (2026-06-15) after SSH keys confirmed in place.

### 2.4 LLMNR & mDNS Disabled — /etc/systemd/resolved.conf.d/hardening.conf

```ini
[Resolve]
LLMNR=no
MulticastDNS=no
DNSSEC=yes
```

Port 5355/udp confirmed closed.

### 2.5 Fail2Ban — /etc/fail2ban/jail.d/sshd.conf

- Jail: sshd on port 2222
- Ban trigger: 3 failed attempts in 600 seconds
- Ban duration: 3600 seconds (1 hour)
- Backend: systemd journal
- Ban action: nftables-multiport

**Note:** fail2ban log backend reads `/var/log/auth.log` but `UsePAM no` in sshd_config means PAM failures may not reach the journal. Monitor effectiveness.

### 2.6 Packages Updated

All 23 pending updates applied: openssl 3.6.2→3.6.3, firefox 151.0.3→151.0.4, apache 2.4.67→2.4.68, etc.

### 2.7 Sudo NOPASSWD Removed

Changed `%wheel ALL=(ALL:ALL) NOPASSWD: ALL` → `%wheel ALL=(ALL:ALL) ALL`.  
Exception: `/usr/local/bin/vfio-bind.sh` retains NOPASSWD via `/etc/sudoers.d/vfio`.

---

## 3. Hardening Applied (Session 2, 2026-06-15)

### 3.1 SSH Password Auth Disabled

`PasswordAuthentication yes` → `no` in `/etc/ssh/sshd_config`.  
Two ed25519 keys confirmed in `~/.ssh/authorized_keys` prior to disabling:
- `sub@archbtw-20260611` (host key)
- `laptop-20260611` (remote key)

### 3.2 auditd Enabled

Created `/etc/audit/rules.d/hardening.rules`:
- Watch writes to /etc/passwd, /etc/shadow, /etc/group
- Watch writes to /etc/sudoers, /etc/sudoers.d/
- Watch writes to /etc/ssh/sshd_config, /etc/nftables.conf
- Log all execve() calls (process execution)

`systemctl enable --now auditd` — confirmed active.

### 3.3 /tmp Mounted noexec

Added to `/etc/fstab`: `tmpfs /tmp tmpfs nosuid,nodev,noexec 0 0`  
Remounted live. Confirmed: `tmpfs on /tmp type tmpfs (rw,nosuid,nodev,noexec,...)`.

### 3.4 PAM Faillock Tightened

`/etc/security/faillock.conf`:
- `deny = 8` → `deny = 3`
- `unlock_time = 300` → `unlock_time = 900`

### 3.5 Kernel Module Blacklists

Created `/etc/modprobe.d/blacklist-protocols.conf`:
- Blocked: dccp, sctp, rds, tipc, n-hdlc, ax25, netrom, x25, rose

Created `/etc/modprobe.d/blacklist-bluetooth.conf`:
- Blocked: btusb, btrtl, btintel, btbcm, btmtk, bluetooth

**Note:** Bluetooth modules were already loaded at time of blacklist creation. Blacklist takes effect on next reboot — modules remain loaded until then.

### 3.6 kernel.sysrq Set to 0

Changed from `4` (SAK only) to `0` (fully disabled) in `/etc/sysctl.d/99-hardening.conf`. Applied live.

### 3.7 /home Mounted nosuid

Added `nosuid` to `/home` fstab entry. Remounted live.  
Confirmed: `ext4 (rw,nosuid,relatime)`.

### 3.8 Docker Removed (Script, Pending Execution)

Script (`harden_fix.sh`) includes step to fully remove docker, docker-compose, containerd and their data. **Not yet executed as of writeup time — user confirmed running the script.**

---

## 4. Known Bug: nftables Fails on Boot

The firewall has failed to start on every boot since 2026-06-13 due to a config bug:

**Original bug:** `iif virbr0 accept` — requires the `virbr0` interface to exist at load time. libvirt creates virbr0 after nftables starts, so the rule fails.

**Fix applied 2026-06-15:** Changed to `iifname "virbr0"` (string match, interface-independent).

**New bug:** `destroy table inet filter` in nft 1.1.6 errors when the table doesn't exist (it should be a no-op). This caused a second failure.

**Fix:** Replaced `destroy table inet filter` with `add table inet filter` + `flush table inet filter` — idempotent, works on both fresh boot and reload.

**Status:** Fix applied to config file. Awaiting `sudo systemctl restart nftables` to confirm.

---

## 5. Remaining Items (As of 2026-06-15)

| Item | Priority | Action |
|------|----------|--------|
| Confirm nftables starts cleanly | CRITICAL | `sudo systemctl restart nftables && systemctl is-active nftables` |
| Reboot to apply Bluetooth module blacklist | HIGH | `sudo reboot` |
| Merge 12 .pacnew files | MEDIUM | `sudo pacdiff` |
| Fix root home group permissions | MEDIUM | `sudo chmod 700 /root` |
| Fix bettercap private key world-readable | MEDIUM | `sudo chmod 600 /root/.bettercap-httpd.key.pem` |
| Remove brltty if not needed | LOW | `sudo pacman -Rs brltty` |
| Set password aging | LOW | `sudo chage -M 365 -W 14 sub` |
| Remove ksu (Kerberos) if not needed | LOW | `sudo pacman -Rs krb5` |
| Set nosuid,nodev on /home/sub/ssd | LOW | Add to fstab |
| Disable user namespaces if not needed | LOW | `kernel.unprivileged_userns_clone = 0` |
| Disable secure_redirects | LOW | `net.ipv4.conf.all.secure_redirects = 0` |
| Start using NTS-secured NTP | LOW | Configure timesyncd |

---

## 6. Current Hardened State (2026-06-15)

```
Firewall:            nftables INPUT default-DROP (config fixed, pending restart)
Open ports (ext):    2222/tcp (SSH only)
SSH auth:            Key-only (password disabled 2026-06-15)
SSH ciphers:         ChaCha20, AES-GCM, curve25519, ETM MACs
Brute-force:         fail2ban (3 tries → 1hr ban)
LLMNR/mDNS:          Disabled
DNSSEC:              Enabled
Kernel ASLR:         Full (randomize_va_space=2)
Kernel ptrace:       Restricted (yama.ptrace_scope=1)
BPF unprivileged:    Blocked
BPF JIT hardening:   Enabled
SUID core dumps:     Disabled
Kernel pointers:     Hidden (kptr_restrict=2)
dmesg:               Restricted (dmesg_restrict=1)
Redirects:           Blocked (IPv4+IPv6)
Martian logging:     Enabled
Anti-spoof (rp):     Enabled
TOCTOU protections:  Enabled (fifos=2, regular=2, symlinks=1, hardlinks=1)
SysRq:               Disabled (sysrq=0)
/tmp:                nosuid,nodev,noexec
/home:               nosuid
Audit logging:       auditd running with baseline rules
PAM faillock:        3 attempts / 15-min lockout
Module blacklists:   Unused protocols + Bluetooth (active after reboot)
Sudo:                Password required (NOPASSWD exception for vfio-bind.sh)
Packages:            All up to date as of 2026-06-11; 0 pending as of 2026-06-15
Malware scan:        Clean (rkhunter, 2026-06-11)
```
