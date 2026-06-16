# SSH Key Topology — desktop (archbtw) ⇄ laptop

Documented 2026-06-16.

## The two machines
| | Desktop (this box, `archbtw`) | Laptop |
|---|---|---|
| LAN address | 192.168.1.64 | 192.168.1.25 |
| sshd listens on | port 2222 | port 22 |
| Own private key `~/.ssh/id_ed25519` | `sub@archbtw` = SHA256:Z2/7…vEo (passphrase-protected as of 2026-06-16) | `laptop-2026…` = SHA256:fmqD…JzA |
| `~/.ssh/authorized_keys` (who may log IN) | `fmqD…` (laptop) only | (assumed) `Z2/7…` (desktop) |

Self-loop entry (`Z2/7…` in the desktop's own authorized_keys) was REMOVED on
2026-06-16, so `ssh desktop` run from the desktop itself no longer works (was only
needed for loopback). Re-add `~/.ssh/id_ed25519.pub` to authorized_keys if loopback
is ever wanted again.

## Golden rule
- **Private key** proves identity → stays on the machine you connect FROM, never copied.
- **Public key** goes into `authorized_keys` on the machine you connect TO (the guest list).
- To allow A→B, B's `authorized_keys` must contain A's *public* key.

## `~/.ssh/config` quirk
Both aliases use `IdentityFile ~/.ssh/id_ed25519`, which means "this machine's own
key" — a DIFFERENT key on each box (Z2/7 on desktop, fmqD on laptop).

```
Host laptop      # -> sub@192.168.1.25:22,  offers this box's id_ed25519
Host desktop     # -> sub@192.168.1.64:2222, offers this box's id_ed25519
```

## Working directions (current)
| Login | Offers (private, FROM) | Needs in authorized_keys of (TO) | Status |
|---|---|---|---|
| laptop → desktop | laptop `fmqD…` | desktop | OK (present) |
| desktop → laptop | desktop `Z2/7…` | laptop | OK if set up before |
| desktop → desktop (loopback) | desktop `Z2/7…` | desktop | removed (intentional) |

## Passphrase — when it's asked
The passphrase ONLY unlocks the desktop's private key `Z2/7…`. It is NOT the
login/sudo password — totally separate secret.

- Asked when THIS box USES its key to connect OUT: `ssh laptop`, `scp`/`rsync`/`sftp`
  to laptop, `git` over ssh with this key.
- With `ssh-agent`: prompted ONCE per login session, then cached — run
  `eval "$(ssh-agent -s)" && ssh-add ~/.ssh/id_ed25519`. New boot / new session = empty
  agent = prompted again on first use.
- Without the agent: prompted on EVERY ssh/scp/git invocation.
- NOT asked when the laptop logs INTO this desktop (that uses the laptop's key; the
  desktop only checks the public key in authorized_keys — no private key, no passphrase).
- NOT related to: system login, screen unlock, or sudo (those use the PAM account password).
```
```
