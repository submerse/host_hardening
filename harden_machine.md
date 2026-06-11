# Machine Hardening Report
**Host:** archbtw (Arch Linux, kernel 7.0.11-arch1-1)  
**User:** sub (uid=1000, wheel group)  
**Date:** 2026-06-11

---

## 1. Malware / Rootkit Scan Results

**Tool:** rkhunter 1.4.6

**Outcome: CLEAN — no malware, no rootkits found.**

| Check | Result |
|-------|--------|
| Known rootkit files/directories | None found |
| Possible rootkit strings | None found |
| Running processes for suspicious files | None found |
| Login backdoors | None found |
| Sniffer log files | None found |
| Suspicious directories | None found |
| Hidden files scan | Clean |

**Warnings raised (all false positives):**

| Warning | Reason |
|---------|--------|
| `/usr/bin/fgrep` | Shell script wrapper — expected on modern Linux |
| `/usr/bin/ldd` | Bash script by design for security reasons — known FP |
| `/dev/shm/i3-log-3631` | i3 window manager runtime log — benign |

Login history shows **no remote SSH connections** — only local tty logins by `sub`. No unauthorized access detected.

---

## 2. Vulnerabilities Found (Pre-Hardening)

### Critical

| Issue | Detail |
|-------|--------|
| **No host firewall** | `nftables.service` was disabled. All ports were wide open. |
| **23 packages outdated** | Including `openssl 3.6.2` (security-critical library) and `firefox 151.0.3` |
| **SSH password auth enabled** | `PasswordAuthentication yes` on a publicly-exposed port — brute-forceable |
| **NOPASSWD sudo for ALL commands** | `%wheel ALL=(ALL:ALL) NOPASSWD: ALL` — full root with no password prompt |

### High

| Issue | Detail |
|-------|--------|
| **LLMNR enabled on all interfaces** | Port 5355/udp open — allows Responder-style MITM credential capture on local network |
| **mDNS on all interfaces** | Port 5353/udp — reduces local network attack surface |
| **Missing brute-force protection** | No fail2ban or sshguard — SSH open to unlimited login attempts |
| **nftables.conf had wrong port** | Default config allowed port 22 (SSH runs on 2222) — enabling it would have silently blocked SSH |

### Medium (sysctl gaps)

| Setting | Was | Should Be |
|---------|-----|-----------|
| `net.ipv4.conf.all.send_redirects` | 1 | 0 — prevents ICMP redirect MITM |
| `net.ipv6.conf.all.accept_redirects` | 1 | 0 |
| `kernel.kptr_restrict` | 0 | 2 — hides kernel pointers from /proc |
| `net.core.bpf_jit_harden` | 0 | 2 — hardens BPF JIT against exploits |
| `fs.suid_dumpable` | 2 | 0 — prevents SUID processes creating core dumps |
| `kernel.yama.ptrace_scope` | unset | 1 — restricts ptrace to parent processes |
| `fs.protected_fifos/regular` | unset | 2 — prevents TOCTOU attacks |
| `net.ipv4.icmp_echo_ignore_broadcasts` | unset | 1 — blocks smurf attacks |
| `net.ipv4.conf.all.log_martians` | unset | 1 — log spoofed packets |
| `net.ipv4.conf.all.rp_filter` | unset | 1 — reverse path filtering (anti-spoof) |

---

## 3. Changes Applied

### 3.1 Firewall — `/etc/nftables.conf`

Rewrote config and enabled `nftables.service` (was disabled).

**Policy:** INPUT default-DROP, OUTPUT default-ACCEPT, no FORWARD chain (Docker/libvirt manage their own).

```
table inet filter {
  chain input {
    policy drop
    ct state invalid                → DROP
    ct state {established,related}  → ACCEPT
    iif lo                          → ACCEPT
    icmp/icmpv6                     → ACCEPT
    tcp dport 2222 (new)            → ACCEPT
    everything else                 → rate-limited REJECT
  }
  chain output { policy accept }
}
```

Fixed: original config opened port 22 (SSH runs on 2222).

**Verify:** `sudo nft list ruleset`

### 3.2 Kernel Hardening — `/etc/sysctl.d/99-hardening.conf`

Applied and live (persists across reboots):

```
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.all.rp_filter = 1
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
net.core.bpf_jit_harden = 2
kernel.unprivileged_bpf_disabled = 1
fs.suid_dumpable = 0
kernel.yama.ptrace_scope = 1
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
kernel.sysrq = 4
```

**Verify:** `sysctl kernel.kptr_restrict net.core.bpf_jit_harden fs.suid_dumpable`

### 3.3 SSH Hardening — `/etc/ssh/sshd_config.d/99-hardening.conf`

Applied as a drop-in (does not overwrite the base config):

- **Ciphers restricted** to: `chacha20-poly1305`, `aes256-gcm`, `aes128-gcm`
- **MACs restricted** to ETM (Encrypt-then-MAC) variants only
- **Key exchange** restricted to: `curve25519-sha256`, `diffie-hellman-group16/18-sha512`
- **AllowUsers sub** — only your account can SSH in
- **LoginGraceTime 30** — down from 120s (reduces timing window for attacks)
- **MaxStartups 3:50:10** — limits concurrent unauthenticated connections
- **PermitUserEnvironment no**, **AllowAgentForwarding no**, **UseDNS no**

**Verify:** `sudo sshd -T | grep -E "ciphers|macs|kexalgorithms|allowusers"`

### 3.4 LLMNR & mDNS Disabled — `/etc/systemd/resolved.conf.d/hardening.conf`

```ini
[Resolve]
LLMNR=no
MulticastDNS=no
DNSSEC=yes
```

Port 5355/udp is now closed. Prevents Responder-style LLMNR poisoning attacks.

**Verify:** `ss -ulnp | grep 5355` (should return nothing)

### 3.5 Fail2Ban — `/etc/fail2ban/jail.d/sshd.conf`

Installed and running. Configuration:
- **Jail:** sshd on port 2222
- **Ban trigger:** 3 failed attempts within 600 seconds
- **Ban duration:** 3600 seconds (1 hour)
- **Backend:** systemd journal
- **Ban action:** nftables (blocks at firewall level)

**Verify:** `sudo fail2ban-client status sshd`

### 3.6 System Packages Updated

All 23 pending updates applied, including:
- `openssl 3.6.2 → 3.6.3` (security library)
- `firefox 151.0.3 → 151.0.4`
- `apache 2.4.67 → 2.4.68`
- `lib32-openssl 3.6.2 → 3.6.3`

---

## 4. Remaining Risks (Manual Action Required)

### 4.1 SSH Password Authentication Still Enabled

**Risk:** Password auth is vulnerable to brute force and credential stuffing. Fail2ban mitigates but does not eliminate this.

**Action:** Generate an SSH key and switch to key-only auth:

```bash
# Generate a strong key
ssh-keygen -t ed25519 -C "$(hostname)-$(date +%Y%m%d)"

# Add your public key
cat ~/.ssh/id_ed25519.pub >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys

# Test key auth works BEFORE disabling password auth
ssh -p 2222 -i ~/.ssh/id_ed25519 sub@localhost

# Then disable password auth
sudo sed -i 's/PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo systemctl reload sshd
```

### 4.2 ~~NOPASSWD Sudo for All Commands~~ — FIXED 2026-06-11

Changed `%wheel ALL=(ALL:ALL) NOPASSWD: ALL` → `%wheel ALL=(ALL:ALL) ALL`.  
Sudo now requires your password for all commands.  
`/usr/local/bin/vfio-bind.sh` remains passwordless via `/etc/sudoers.d/vfio`.

### 4.3 Docker Security

Docker is running and manages its own firewall rules. Be aware:
- Published container ports (`-p 8080:80`) bypass the host INPUT firewall — Docker adds its own PREROUTING rules
- If you expose a container port, it is accessible from the network even with our firewall in place
- Use `--network=none` or `--network=host` consciously; avoid `-p 0.0.0.0:PORT:PORT` for sensitive services

**Action:** Create `/etc/docker/daemon.json` to restrict Docker's network exposure:
```json
{
  "iptables": true,
  "default-address-pools": [{"base": "172.30.0.0/16", "size": 24}],
  "log-driver": "journald"
}
```

### 4.4 Apache Running (Port Not Exposed)

`suexec` (Apache SUID binary) is installed. If Apache/httpd is not actively used, consider:
```bash
sudo systemctl disable --now httpd
```

### 4.5 Automatic Security Updates

Arch is rolling-release and does not have unattended-upgrades. Consider setting a calendar reminder or pacman hook to apply updates weekly. Security advisories are at: https://security.archlinux.org/

---

## 5. Current Hardened State

```
Firewall:          nftables INPUT default-DROP (enabled, persistent)
Open ports (ext):  2222/tcp (SSH only)
SSH auth:          Key + Password (password should be disabled — see §4.1)
SSH ciphers:       Modern only (ChaCha20, AES-GCM, curve25519)
Brute-force:       fail2ban (3 tries → 1hr ban)
LLMNR/mDNS:        Disabled
DNSSEC:            Enabled
Kernel ASLR:       Full (randomize_va_space=2)
Kernel ptrace:     Restricted (yama.ptrace_scope=1)
BPF unprivileged:  Blocked
BPF JIT hardening: Enabled
SUID core dumps:   Disabled
Kernel pointers:   Hidden from userspace
Redirects:         Blocked (IPv4+IPv6)
Martian logging:   Enabled
Anti-spoof (rp):   Enabled
Malware scan:      Clean (rkhunter, 2026-06-11)
Packages:          All up to date as of 2026-06-11
```

---

## 6. Useful Commands

```bash
# Check firewall rules
sudo nft list ruleset

# Check what's blocked by firewall (needs logging rule added first)
sudo journalctl -k | grep "nft drop"

# Check fail2ban status
sudo fail2ban-client status sshd

# Check for new package updates
checkupdates

# Re-run rootkit scan
sudo rkhunter --check --sk

# Check open ports
ss -tlnp

# Check sysctl hardening
sysctl -a | grep -E "kptr_restrict|bpf_jit|suid_dumpable|ptrace_scope"
```
