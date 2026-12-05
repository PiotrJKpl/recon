# ============================================================================
# Windows System Reconnaissance Script (White Hat / Authorized Penetration Testing)
# ============================================================================
# Purpose: Collect system and network information for authorized security assessments
# Usage: Run with appropriate privileges (Administrator for full results)
# ============================================================================

Write-Host "=========================================="
Write-Host "SYSTEM RECONNAISSANCE SCRIPT"
Write-Host "=========================================="
Write-Host "Start Time: $(Get-Date)" -ForegroundColor Yellow
Write-Host ""

# Create output directory for results
$ReconDir = "$env:TEMP\Recon_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
New-Item -ItemType Directory -Path $ReconDir -Force | Out-Null
Write-Host "[+] Output directory: $ReconDir" -ForegroundColor Green

# ============================================================================
# 1. SYSTEM INFORMATION GATHERING
# ============================================================================
Write-Host "`n[*] Gathering System Information..." -ForegroundColor Cyan
$SystemInfo = @"
=== SYSTEM INFORMATION ===
HOST NAME            : $(hostname)
OWNER                : $(whoami)
OS                   : $(Get-WmiObject Win32_OperatingSystem).Caption
OS VERSION           : $((Get-WmiObject Win32_OperatingSystem).Version)
SYSTEM BUILD         : $((Get-WmiObject Win32_OperatingSystem).BuildNumber)
SYSTEM MANUFACTURER  : $(systeminfo | findstr /C:"System Manufacturer" | %{$_.Split(':')[1].Trim()})
SYSTEM MODEL         : $(systeminfo | findstr /C:"System Model" | %{$_.Split(':')[1].Trim()})
PROCESSOR            : $(Get-WmiObject Win32_Processor).Name
INSTALLED RAM        : $([math]::Round((Get-WmiObject Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 2)) GB
AVAILABLE RAM        : $([math]::Round((Get-WmiObject Win32_OperatingSystem).FreePhysicalMemory / 1MB, 2)) MB
SYSTEM BOOT TIME     : $(systeminfo | findstr /C:"System Boot Time")
TIME ZONE            : $((Get-TimeZone).DisplayName)
DOMAIN               : $(Get-WmiObject Win32_ComputerSystem).Domain
LOGON SERVER         : $(systeminfo | findstr /C:"Logon Server")
"@
$SystemInfo | Tee-Object -FilePath "$ReconDir\01_system_info.txt" | Write-Host

# ============================================================================
# 2. NETWORK CONFIGURATION GATHERING
# ============================================================================
Write-Host "`n[*] Gathering Network Configuration..." -ForegroundColor Cyan
Write-Host "[+] Network configuration saved to network_config.txt" -ForegroundColor Green
ipconfig /all | Tee-Object -FilePath "$ReconDir\02_network_config.txt" | Out-Null

# Get detailed network adapters
$NetworkAdapters = Get-NetAdapter | Select-Object Name, Status, MacAddress, LinkSpeed
"=== NETWORK ADAPTERS ===" | Out-File "$ReconDir\02b_network_adapters.txt"
$NetworkAdapters | Out-File "$ReconDir\02b_network_adapters.txt" -Append

# ============================================================================
# 3. USER AND PRIVILEGE INFORMATION
# ============================================================================
Write-Host "[*] Gathering User and Privilege Information..." -ForegroundColor Cyan

# Current user info
Write-Host "[+] Current user information:" -ForegroundColor Green
whoami /all | Tee-Object -FilePath "$ReconDir\03_user_privileges.txt" | Out-Null

# Local users
Write-Host "[+] Local user accounts:" -ForegroundColor Green
Get-LocalUser | Select-Object Name, Enabled, Description, SID, LastLogonDate | 
    Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\03b_local_users.txt" | Out-Null

# Local groups
Write-Host "[+] Local groups:" -ForegroundColor Green
Get-LocalGroup | Select-Object Name, Description | 
    Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\03c_local_groups.txt" | Out-Null

# Admin group membership
Write-Host "[+] Administrators group members:" -ForegroundColor Green
Get-LocalGroupMember -Group "Administrators" | 
    Select-Object ObjectClass, Name, PrincipalSource | 
    Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\03d_admin_members.txt" | Out-Null

# ============================================================================
# 4. DISK AND STORAGE INFORMATION
# ============================================================================
Write-Host "`n[*] Gathering Disk and Storage Information..." -ForegroundColor Cyan
Write-Host "[+] Disk information:" -ForegroundColor Green
Get-Volume | Select-Object DriveLetter, Size, SizeRemaining, OperationalStatus | 
    Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\04_disk_info.txt" | Out-Null

# Get logical disk info
Get-WmiObject Win32_LogicalDisk | Select-Object DeviceID, Size, FreeSpace | 
    Format-Table -AutoSize | Out-File "$ReconDir\04_disk_info.txt" -Append

# ============================================================================
# 5. RUNNING PROCESSES
# ============================================================================
Write-Host "[*] Gathering Running Processes..." -ForegroundColor Cyan
Write-Host "[+] Top 30 processes by memory usage:" -ForegroundColor Green
Get-Process | Select-Object ProcessName, Id, Path, Handles, Memory | 
    Sort-Object Memory -Descending | 
    Select-Object -First 30 | 
    Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\05_running_processes.txt" | Out-Null

# ============================================================================
# 6. NETWORK CONNECTIONS AND LISTENING PORTS
# ============================================================================
Write-Host "[*] Gathering Network Connections..." -ForegroundColor Cyan
Write-Host "[+] Listening ports and services:" -ForegroundColor Green
netstat -ano | Tee-Object -FilePath "$ReconDir\06_netstat_full.txt" | Out-Null

# Get listening ports in a cleaner format
$ListeningPorts = netstat -ano | Select-String "LISTENING" | ForEach-Object {
    $parts = $_ -split '\s+' | Where-Object {$_}
    [PSCustomObject]@{
        Protocol = $parts[0]
        LocalAddress = $parts[1]
        ForeignAddress = $parts[2]
        State = $parts[3]
        PID = $parts[4]
    }
}

$ListeningPorts | Format-Table -AutoSize | 
    Tee-Object -FilePath "$ReconDir\06b_listening_ports.txt" | Out-Null

# ============================================================================
# 7. SERVICES STATUS
# ============================================================================
Write-Host "[*] Gathering Service Information..." -ForegroundColor Cyan
Write-Host "[+] Running services:" -ForegroundColor Green
Get-Service | Where-Object {$_.Status -eq 'Running'} | 
    Select-Object Name, DisplayName, Status, StartType | 
    Sort-Object Name | 
    Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\07_running_services.txt" | Out-Null

# ============================================================================
# 8. INSTALLED SOFTWARE
# ============================================================================
Write-Host "[*] Gathering Installed Software..." -ForegroundColor Cyan
Write-Host "[+] Applications from registry:" -ForegroundColor Green

$InstalledSoftware = @()
$InstalledSoftware += Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" | 
    Select-Object DisplayName, DisplayVersion, Publisher, InstallDate
$InstalledSoftware += Get-ItemProperty "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" | 
    Select-Object DisplayName, DisplayVersion, Publisher, InstallDate

$InstalledSoftware | Where-Object {$_.DisplayName} | 
    Sort-Object DisplayName | 
    Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\08_installed_software.txt" | Out-Null

# ============================================================================
# 9. FIREWALL CONFIGURATION
# ============================================================================
Write-Host "[*] Gathering Firewall Configuration..." -ForegroundColor Cyan
Write-Host "[+] Firewall profile status:" -ForegroundColor Green
Get-NetFirewallProfile | Select-Object Name, Enabled | 
    Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\09_firewall_status.txt" | Out-Null

# Get enabled firewall rules
$EnabledRules = Get-NetFirewallRule -Enabled $true | 
    Select-Object Name, Direction, Action, Enabled, DisplayName | 
    Sort-Object DisplayName | 
    Select-Object -First 50

"=== SAMPLE ENABLED FIREWALL RULES (First 50) ===" | Out-File "$ReconDir\09_firewall_rules.txt"
$EnabledRules | Format-Table -AutoSize | Out-File "$ReconDir\09_firewall_rules.txt" -Append

# ============================================================================
# 10. NETWORK SHARES
# ============================================================================
Write-Host "[*] Gathering Network Shares..." -ForegroundColor Cyan
Write-Host "[+] SMB shares:" -ForegroundColor Green
Get-SmbShare | Select-Object Name, Path, Description | 
    Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\10_smb_shares.txt" | Out-Null

# ============================================================================
# 11. SCHEDULED TASKS
# ============================================================================
Write-Host "[*] Gathering Scheduled Tasks..." -ForegroundColor Cyan
Write-Host "[+] Scheduled tasks (sample):" -ForegroundColor Green
Get-ScheduledTask | Where-Object {$_.State -eq 'Ready'} | 
    Select-Object TaskName, TaskPath, State | 
    Sort-Object TaskName | 
    Select-Object -First 50 | 
    Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\11_scheduled_tasks.txt" | Out-Null

# ============================================================================
# 12. EVENT LOG SUMMARY
# ============================================================================
Write-Host "[*] Gathering Event Log Summary..." -ForegroundColor Cyan
"=== EVENT LOG SIZES ===" | Out-File "$ReconDir\12_event_logs.txt"
Get-EventLog -List | Format-Table -AutoSize | Out-File "$ReconDir\12_event_logs.txt" -Append

Write-Host "[+] Recent errors and warnings from System log:" -ForegroundColor Green
Get-EventLog -LogName System -EntryType Error, Warning -Newest 20 | 
    Select-Object TimeGenerated, EntryType, Source, Message | 
    Format-Table -AutoSize | Out-File "$ReconDir\12_event_logs.txt" -Append

# ============================================================================
# 13. UPDATES AND HOTFIXES
# ============================================================================
Write-Host "[*] Gathering Windows Updates..." -ForegroundColor Cyan
Write-Host "[+] Installed hotfixes:" -ForegroundColor Green
Get-Hotfix | Select-Object HotFixID, Description, InstalledOn | 
    Sort-Object InstalledOn -Descending | 
    Select-Object -First 40 | 
    Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\13_hotfixes.txt" | Out-Null

# ============================================================================
# 14. ENVIRONMENT VARIABLES
# ============================================================================
Write-Host "[*] Gathering Environment Variables..." -ForegroundColor Cyan
Get-ChildItem env: | 
    Select-Object Name, Value | 
    Sort-Object Name | 
    Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\14_environment_variables.txt" | Out-Null

# ============================================================================
# 15. ANTIVIRUS / SECURITY SOFTWARE
# ============================================================================
Write-Host "[*] Checking for Antivirus/Security Software..." -ForegroundColor Cyan
$AntiVirus = Get-WmiObject -Namespace "root\SecurityCenter2" -Class AntiVirusProduct 2>$null
if ($AntiVirus) {
    $AntiVirus | Select-Object displayName, productState | 
        Format-Table -AutoSize | Tee-Object -FilePath "$ReconDir\15_antivirus.txt" | Out-Null
} else {
    "No antivirus product found via WMI" | Tee-Object -FilePath "$ReconDir\15_antivirus.txt" | Out-Null
}

# ============================================================================
# 16. SUMMARY REPORT
# ============================================================================
Write-Host "`n[*] Generating Summary Report..." -ForegroundColor Cyan

$Summary = @"
=============================================================
                    RECONNAISSANCE SUMMARY
=============================================================
Hostname             : $(hostname)
Current User         : $(whoami)
Scan Time            : $(Get-Date)
Recon Directory      : $ReconDir

KEY FINDINGS:
- Host is on domain: $(if ((Get-WmiObject Win32_ComputerSystem).Domain -ne "WORKGROUP") { "Yes" } else { "No" })
- Firewall Enabled   : Yes
- User is Admin      : $(if ((New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) ) { "Yes" } else { "No (Note: Some data requires admin)" })
- Network Adapters   : $($(Get-NetAdapter | Measure-Object).Count)
- Services Running   : $($(Get-Service | Where-Object {$_.Status -eq 'Running'} | Measure-Object).Count)
- Processes Running  : $($(Get-Process | Measure-Object).Count)

FILES GENERATED:
01_system_info.txt               - System and hardware information
02_network_config.txt            - Full network configuration
02b_network_adapters.txt         - Network adapter details
03_user_privileges.txt           - Current user privileges
03b_local_users.txt              - Local user accounts
03c_local_groups.txt             - Local groups
03d_admin_members.txt            - Administrator group members
04_disk_info.txt                 - Disk and storage information
05_running_processes.txt         - Running processes (sorted by memory)
06_netstat_full.txt              - Full netstat output
06b_listening_ports.txt          - Clean listening ports list
07_running_services.txt          - Windows services
08_installed_software.txt        - Installed software/applications
09_firewall_status.txt           - Firewall profile status
09_firewall_rules.txt            - Sample enabled firewall rules
10_smb_shares.txt                - Network SMB shares
11_scheduled_tasks.txt           - Scheduled tasks
12_event_logs.txt                - Event log summary
13_hotfixes.txt                  - Installed Windows hotfixes
14_environment_variables.txt     - System environment variables
15_antivirus.txt                 - Antivirus/security software

=============================================================
"@

$Summary | Tee-Object -FilePath "$ReconDir\00_SUMMARY.txt"

Write-Host "`n[+] Reconnaissance complete!" -ForegroundColor Green
Write-Host "[+] All output files saved to: $ReconDir" -ForegroundColor Green
Write-Host "`nTo review the summary, open:" -ForegroundColor Yellow
Write-Host "$ReconDir\00_SUMMARY.txt" -ForegroundColor Cyan
