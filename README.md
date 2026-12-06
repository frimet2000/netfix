**English** · [עברית](README.he.md)

# NetFix — fix Windows file sharing after an update

[![Download](https://img.shields.io/badge/Download-NetFixSetup.exe-0078D4?style=for-the-badge&logo=windows)](https://github.com/frimet2000/netfix/releases/latest/download/NetFixSetup.exe)
[![Latest release](https://img.shields.io/github/v/release/frimet2000/netfix?style=for-the-badge)](https://github.com/frimet2000/netfix/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/frimet2000/netfix/total?style=for-the-badge)](https://github.com/frimet2000/netfix/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

**⬇️ [Download NetFixSetup.exe](https://github.com/frimet2000/netfix/releases/latest/download/NetFixSetup.exe)** — one file, Windows 10/11, no dependencies.

> "It worked yesterday." After a Windows update, one PC can no longer open shared
> folders on another one in the same workgroup. NetFix finds out why and fixes it —
> **on both computers at once**, even when SMB itself is the thing that's broken.

![NetFix UI](docs/ui-screenshot-en.png)

## What it fixes

| Symptom / cause | Fix |
|---|---|
| Network profile is **Public** (sharing blocked) | Switch to Private |
| *File and Printer Sharing* firewall rules disabled | Enable them |
| SMB signing forced by an update (`RequireSecuritySignature`) | Relax the requirement |
| Server / Workstation / Function Discovery services stopped | Set to Automatic and start |
| Insecure guest auth blocked (`AllowInsecureGuestAuth=0`) | Allow it |
| NTLM compatibility level too low | `LmCompatibilityLevel=3` |
| Broken name resolution (NetBIOS / LLMNR) | Sync the **hosts** file on both sides |
| Legacy SMBv1 enabled | Disable it |
| Computers in **different workgroups** | Join the shared one (reboot needed) |
| Network Discovery blocked / SMB2-3 off / client requires signing (24H2) | Enable / relax |
| Account has no password, no shared folders, machine is domain-joined | Reported (needs your decision) |

A **one-click "connect these computers"** flow runs a 9-step pipeline: local diagnosis →
reachability → remote diagnosis → raw SMB check both ways → local fixes → remote fixes →
hosts sync → final verification. It can also create a dedicated sharing account so
`\\computer\folder` never asks for a password.

## Why it works when Windows can't

You can't use broken SMB to repair SMB. NetFix agents talk over **their own channel**:

- **Discovery:** UDP broadcast every 3 s plus a /24 sweep — independent of Network Discovery.
- **Transport:** TCP `47654`, AES-GCM frames with HKDF-derived keys from a shared secret.
- **Raw SMB probe:** a bare SMB2 NEGOTIATE on TCP/445 reads dialect, signing and NTSTATUS without Windows' own layers.
- **Signed auto-update:** agents pull newer versions from each other over that channel, verified with Ed25519 — no internet or server.

## Install

Download [`NetFixSetup.exe`](https://github.com/frimet2000/netfix/releases/latest/download/NetFixSetup.exe)
and run it on **each** computer. Double-click = one UAC prompt, no wizard; the UI opens when done.
Computers running NetFix find each other automatically.

| Command | Effect |
|---|---|
| `NetFixSetup.exe` | Interactive install |
| `NetFixSetup.exe /silent /KEY=<shared-secret>` | Fully silent (GPO / RMM / PDQ) |
| `NetFixSetup.exe /PEERS=192.168.1.20,192.168.1.21` | Pre-pair by IP |
| `NetFixSetup.exe /uninstall [/silent]` | Full removal |

Use the same `/KEY=` on every machine — without a key the channel is unencrypted.
The service runs as LocalSystem so it can repair firewall, registry, services and workgroup
settings with nobody logged in. Log: `%ProgramData%\NetFix\install.log`.

> **SmartScreen:** if Windows warns about an unrecognised app, choose *More info → Run anyway*,
> or verify the file first against the SHA-256 shown in the release notes.

## Build from source

```powershell
# Go 1.24+
go build -ldflags "-s -w" -o dist/netfix.exe ./cmd/netfix
.\build.ps1        # builds, signs and packages dist\NetFixSetup.exe
go test ./...
```

Full documentation (Hebrew): [README.he.md](README.he.md).

## Contributing

Issues and PRs are welcome — especially reports of Windows builds or NAS devices where a
fix doesn't help. Please include `%ProgramData%\NetFix\netfix.log`.

## License

[MIT](LICENSE)
