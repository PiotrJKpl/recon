# Authorized Reconnaissance Toolkit

This directory contains read-oriented reconnaissance scripts for authorized
security assessments. Run them only against systems and networks for which you
have explicit written permission. Network scans can be noisy and some local
enumeration requires elevated privileges.

## Available scripts

| Script | Platform | Purpose | Output |
|---|---|---|---|
| `recon_script.ps1` | Windows | Local system, user, storage, process, service, firewall, software, and security inventory | `$env:TEMP\Recon_YYYYMMDD_HHMMSS\` |
| `network_recon.ps1` | Windows | ICMP discovery and common-port scanning for an automatically detected `192.168.x.x` network | `$env:TEMP\NetworkRecon_YYYYMMDD_HHMMSS\` |
| `monitor_scans.ps1` | Windows | Monitors running `nmap` processes and saves a listing of a specific scan directory | Hard-coded scan directory, plus `scan_monitor_complete.txt` |
| `recon_script.sh` | Linux/Unix | Local system, network, account, package, firewall, SSH, scheduler, and permission inventory | `/tmp/Recon_YYYYMMDD_HHMMSS/` |
| `recon_macos.sh` | macOS | macOS hardware, account, network, process, software, security, and credential-indicator inventory | `./recon_results_YYYYMMDD_HHMMSS/` plus optional console capture |
| `network_discovery.sh` | Linux/macOS/Unix | Parallel ICMP ping sweep for a `/24` network; optionally lists nmap and arp-scan commands | Console only |
| `network_discovery.py` | Python 3, Linux/macOS | Parallel ICMP ping sweep with authorization confirmation, timeout, and thread options | Console only |
| `system_fingerprint.py` | Python 3 | Port probing and banner grabbing for one or more hosts | Console only |

## Common prerequisites

- Written authorization for the target system and network.
- A modern PowerShell or POSIX shell/Python environment appropriate to the
  script.
- Elevated privileges only where noted below. Running without elevation usually
  produces partial results rather than stopping the whole script.
- Do not run active network scripts against third-party, production, or public
  networks unless authorized.

## Windows: local inventory

### `recon_script.ps1`

Requirements:

- Windows 10/11 or Windows Server 2019/2022.
- PowerShell 5.1 or later.
- Administrator privileges are recommended for complete local-account, firewall,
  hotfix, event-log, and SMB data.

Usage:

```powershell
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
.\recon_script.ps1
```

Alternative:

```powershell
powershell -ExecutionPolicy Bypass -File .\recon_script.ps1
```

The script creates timestamped text reports for OS and hardware information,
network configuration, users and groups, disks, processes, listening ports,
running services, installed software, firewall profiles and rules, SMB shares,
scheduled tasks, event logs, hotfixes, environment variables, and antivirus
status. It also creates `00_SUMMARY.txt`.

The script is intended to be read-only, but it should be reviewed before use
because it can expose environment variables, usernames, SSH-related paths,
shares, and security configuration in its output.

## Windows: network discovery

### `network_recon.ps1`

Requirements:

- Windows PowerShell.
- IPv4 connectivity to a `192.168.x.x` network.
- ICMP echo replies must be permitted by the hosts and firewall.
- TCP connection access is required for meaningful port results.

Usage:

```powershell
powershell -ExecutionPolicy Bypass -File .\network_recon.ps1
```

The script automatically chooses the first detected `192.168.x.x` address,
performs a ping sweep from address `.2` through `.254`, checks a fixed list of
16 common TCP ports, and performs a heuristic OS guess from TTL values. It
writes five report files, including discovered hosts, port scan results, TTL
analysis, service guesses, and a network summary.

Limitations:

- It is hard-coded to the first `192.168.x.x` interface and a `/24` scan.
- TTL-based OS identification is a guess, not definitive identification.
- TCP open/closed detection can be affected by firewalls and ICMP filtering.

### `monitor_scans.ps1`

This utility is a site-specific nmap process monitor, not a standalone network
scanner. Before using it, edit `$logdir` in the script to point to the actual
network-recon output directory. It will:

- monitor every running process named `nmap`;
- stop monitoring after nmap exits or after 60 minutes;
- write `scan_monitor_complete.txt` into `$logdir`;
- print a file summary for the directory.

Run it only after nmap scans have been started in the target session:

```powershell
powershell -ExecutionPolicy Bypass -File .\monitor_scans.ps1
```

## Linux/Unix local inventory

### `recon_script.sh`

Requirements:

- Bash.
- Core utilities such as `hostname`, `uname`, `id`, `df`, `mount`, `ps`,
  `find`, and `grep`.
- Root or sudo access is recommended for sudo-policy checks, protected logs,
  SSH configuration, full package and service state, and special permissions.
- Optional tools are used when present, including `ip`/`ifconfig`, `netstat`/
  `ss`, `systemctl`, `lsblk`, `ufw`, `firewall-cmd`, `dpkg`, `rpm`, and `brew`.

Usage:

```bash
chmod +x recon_script.sh
./recon_script.sh
```

or:

```bash
bash recon_script.sh
```

The script creates 16 timestamped report files plus `00_SUMMARY.txt` under
`/tmp/Recon_YYYYMMDD_HHMMSS/`. It records local system data, network configuration,
user and sudo state, disks, processes, listening ports, services, packages,
firewall state, scheduled jobs, environment variables, SSH settings, sudo logs,
special permissions, and kernel modules/parameters.

Some values may require sudo and some commands may be distribution-dependent.
The script attempts to skip unavailable commands, but protected files or
privileged commands may still produce access warnings.

## macOS local inventory

### `recon_macos.sh`

Requirements:

- macOS with Bash or zsh. The script uses zsh-compatible constructs.
- Standard macOS command-line tools such as `system_profiler`, `sw_vers`,
  `dscl`, `scutil`, `profiles`, and `csrutil`.
- Full Disk Access or administrator privileges may be required for some
  protected logs or system settings.
- It is designed for built-in tools; Homebrew is optional.

Usage:

```bash
chmod +x recon_macos.sh
./recon_macos.sh

# Or preserve all console output in a log
./recon_macos.sh | tee recon_out.txt
```

The script creates `./recon_results_YYYYMMDD_HHMMSS/` and saves `ps_aux.txt`
there. Console sections cover hardware, local accounts, network details,
listening ports, running processes, LaunchDaemons/LaunchAgents, cron jobs,
installed applications and developer tools, SSH and cloud/container credential
directories, shell history, recent files, firewall/FileVault/SIP/Gatekeeper,
keychains, proxy settings, and environment-variable indicators.

This script may display sensitive local information, including portions of shell
history and credential-related environment-variable names. Protect its output
and delete it when no longer required.

## Network discovery

### `network_discovery.sh`

Requirements:

- Bash.
- `ping`.
- Optional: `nmap` for additional discovery suggestions and `arp-scan` for
  Layer 2 host/MAC discovery.
- `arp-scan` normally requires sudo or elevated privileges.

Usage:

```bash
chmod +x network_discovery.sh
./network_discovery.sh
./network_discovery.sh 192.168.1 100
```

Arguments:

- First argument: network prefix, for example `192.168.1`.
- Second argument: timeout passed to `ping` (default `100`). The exact unit
  interpretation depends on the platform's `ping` implementation.

The script sends parallel ICMP echo requests for every address from `.1` to
`.254`. It prints active hosts and, if installed, suggests nmap and arp-scan
commands. It does not write a report file or perform a port scan.

### `network_discovery.py`

Requirements:

- Python 3.
- The system `ping` command with Linux/macOS-compatible options.
- ICMP echo requests permitted by local and remote firewalls.

Usage:

```bash
python3 network_discovery.py
python3 network_discovery.py 192.168.1 --timeout 100 --threads 20
python3 network_discovery.py --help
```

Arguments:

- Positional network prefix: default `192.168.0`.
- `-t`, `--timeout`: ping timeout value in milliseconds (default `100`);
  behavior depends on the platform `ping` implementation.
- `-T`, `--threads`: maximum parallel ping workers (default `20`).
- `--skip-auth`: bypass the interactive authorization prompt.

By default the script asks for authorization confirmation before scanning.
It reports active hosts found in `prefix.1` through `prefix.254`, elapsed time,
and suggested follow-up commands. It does not save results to a file.

Use `--skip-auth` only in controlled automation where authorization and scope
are enforced outside the script.

## Port and banner fingerprinting

### `system_fingerprint.py`

Requirements:

- Python 3.
- Direct TCP connectivity to the target ports.
- Written authorization for port scanning and banner grabbing.

Usage:

```bash
python3 system_fingerprint.py 192.168.0.38
python3 system_fingerprint.py 192.168.0.38 192.168.0.40
python3 system_fingerprint.py 192.168.0.38 -p 22,80,443 -t 3 -T 10
python3 system_fingerprint.py --help
```

Arguments:

- One or more positional hosts or IP addresses.
- `-p`, `--ports`: comma-separated TCP port list. The default is a built-in set
  of common FTP, SSH, SMTP, DNS, HTTP, SMB, database, RDP, VNC, and alternate
  HTTP/HTTPS ports.
- `-t`, `--timeout`: connection timeout in seconds (default `2`).
- `-T`, `--threads`: parallel workers (default `10`).
- `--skip-auth`: skip the interactive authorization prompt.

The script attempts a TCP connection, reads a small initial banner where
possible, identifies open ports, and prints heuristic OS/service conclusions.
It does not generate a report file. Banner grabs and OS guesses are
inconclusive and should be verified with appropriate authorized tools.

## Recommended workflow

1. Confirm scope and written authorization.
2. Establish whether this is a local-system baseline or active network scan.
3. Start with `recon_script.ps1`, `recon_script.sh`, or `recon_macos.sh` for a
   local inventory.
4. Use `network_recon.ps1`, `network_discovery.sh`, or
   `network_discovery.py` to discover live hosts.
5. Use `system_fingerprint.py` only against discovered hosts inside the
   authorized scope.
6. Verify and document findings; never treat banner, TTL, or port signatures as
   definitive proof.
7. Store generated reports securely and remove temporary copies when complete.

## Troubleshooting

- **PowerShell execution policy error:** use `-ExecutionPolicy Bypass -Scope
  Process` or run PowerShell with a policy mode approved by the system owner.
- **Access denied or empty sections:** rerun in an elevated shell or verify
  required permissions. Some WMI and event-log access is restricted.
- **Command not found:** install or add the relevant platform utility. Optional
  tools are detected or omitted by the local inventory scripts.
- **No hosts discovered:** verify the correct network prefix, routing, VPN/VLAN
  scope, and whether ICMP is allowed.
- **No open ports:** hosts may block probes or use a firewall; this script may
  not perform a full-port or service-version scan.
- **Wrong Windows network range:** `network_recon.ps1` only supports an
  automatically selected `192.168.x.x` interface and should be edited for
  another subnet.

## Security and legal notice

Reconnaissance and port scanning may be prohibited or restricted by law or
policy even when a tool itself is read-only or non-exploitative. You are
responsible for authorization, scope, rate limiting, handling of collected
data, and compliance with local regulations and organizational policies.
