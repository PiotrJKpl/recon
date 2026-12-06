# Network Reconnaissance Script - Device Discovery and OS Detection
# Purpose: Scan the local network for active hosts and determine their OS

Write-Host "=========================================="
Write-Host "NETWORK RECONNAISSANCE SCRIPT"
Write-Host "=========================================="
Write-Host "Start Time: $(Get-Date)" -ForegroundColor Yellow
Write-Host ""

# Create output directory for network recon results
$ReconDir = "$env:TEMP\NetworkRecon_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
New-Item -ItemType Directory -Path $ReconDir -Force | Out-Null
Write-Host "[+] Output directory: $ReconDir" -ForegroundColor Green

# Get current IP and subnet
$LocalIP = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.IPAddress -like "192.168.*"} | Select-Object -First 1).IPAddress
$SubnetMask = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.IPAddress -like "192.168.*"} | Select-Object -First 1).PrefixLength

if ($LocalIP) {
    $IPParts = $LocalIP.Split(".")
    $NetworkPrefix = "$($IPParts[0]).$($IPParts[1]).$($IPParts[2])"
    Write-Host "[+] Local IP: $LocalIP/$SubnetMask" -ForegroundColor Green
    Write-Host "[+] Network: $NetworkPrefix.0/24" -ForegroundColor Green
} else {
    Write-Host "[-] No IPv4 network found on 192.168.x.x" -ForegroundColor Red
    exit
}

Write-Host ""
Write-Host "[*] Starting ping sweep of entire subnet..." -ForegroundColor Cyan
Write-Host "[*] Scanning 192.168.0.2 - 192.168.0.254 (253 hosts)..." -ForegroundColor Yellow
$ActiveHosts = @()
$DiscoveredHosts = "$ReconDir\01_discovered_hosts.txt"

"=== ACTIVE HOSTS DISCOVERED ===" | Out-File $DiscoveredHosts

# Ping sweep - check all addresses in /24 subnet
for ($i=2; $i -le 254; $i++) {
    $IP = "$NetworkPrefix.$i"
    $ping = New-Object System.Net.NetworkInformation.Ping
    try {
        $result = $ping.Send($IP, 1000)
        if ($result.Status -eq "Success") {
            Write-Host "[+] Host ONLINE: $IP TTL=$($result.Reply.Options.Ttl) ResponseTime=$($result.Reply.RoundtripTime)ms" -ForegroundColor Green
            $ActiveHosts += $IP
            
            # Try to get hostname
            try {
                [System.Net.Dns]::GetHostByAddress($IP) | ForEach-Object {
                    Write-Host "    |--> Hostname: $($_.HostName)" -ForegroundColor Yellow
                    "HOST FOUND: $IP - Hostname: $($_.HostName)" | Out-File $DiscoveredHosts -Append
                }
            } catch {
                Write-Host "    |--> Hostname: Could not resolve" -ForegroundColor Gray
                "HOST FOUND: $IP - Hostname: Could not resolve" | Out-File $DiscoveredHosts -Append
            }
        }
    } catch {
        # Host offline
    }
}

Write-Host "[+] Ping sweep complete. Found $($ActiveHosts.Count) active host(s)" -ForegroundColor Green

# ============================================================================
# PORT SCANNING AND SERVICE ENUMERATION
# ============================================================================
Write-Host ""
Write-Host "[*] Performing port scanning on discovered hosts..." -ForegroundColor Cyan
$PortScanFile = "$ReconDir\02_port_scan_results.txt"
"=== PORT SCANNING RESULTS ===" | Out-File $PortScanFile

$CommonPorts = @(21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 5432, 8080)

foreach ($TargetHost in $ActiveHosts) {
    "Host: $TargetHost" | Out-File $PortScanFile -Append
    $OpenPorts = @()
    
    foreach ($Port in $CommonPorts) {
        try {
            $socket = New-Object System.Net.Sockets.TcpClient
            $socket.Connect($TargetHost, $Port, 500)
            if ($socket.Connected) {
                Write-Host "[+] $TargetHost : Port $Port - OPEN" -ForegroundColor Green
                $OpenPorts += $Port
                "  Port ${Port}: OPEN" | Out-File $PortScanFile -Append
                $socket.Close()
            }
        } catch {
            # Port closed
        }
    }
    
    if ($OpenPorts.Count -eq 0) {
        "  No open common ports found" | Out-File $PortScanFile -Append
    }
    "" | Out-File $PortScanFile -Append
}

# ============================================================================
# OS DETECTION BASED ON TTL AND OPEN PORTS
# ============================================================================
Write-Host ""
Write-Host "[*] Detecting operating systems..." -ForegroundColor Cyan
$OSDetectionFile = "$ReconDir\03_os_detection.txt"
"=== OPERATING SYSTEM DETECTION ===" | Out-File $OSDetectionFile

foreach ($TargetHost in $ActiveHosts) {
    $ping = New-Object System.Net.NetworkInformation.Ping
    try {
        $result = $ping.Send($TargetHost, 1000)
        $TTL = $result.Reply.Options.Ttl
        $RTT = $result.Reply.RoundtripTime
        
        # OS Detection based on TTL
        $OS = "Unknown"
        if ($TTL -ge 64 -and $TTL -le 128) {
            if ($TTL -gt 105) { $OS = "Linux/Unix (TTL likely 64)" }
            elseif ($TTL -ge 95 -and $TTL -le 105) { $OS = "Linux/Unix or macOS (TTL likely 64)" }
            else { $OS = "Windows (TTL likely 128)" }
        } elseif ($TTL -le 64) {
            $OS = "Linux/Unix/macOS (TTL 64)"
        }
        
        "Host: $TargetHost" | Out-File $OSDetectionFile -Append
        "  TTL: $TTL (Initial guessed: $OS)" | Out-File $OSDetectionFile -Append
        "  Response Time: $($RTT)ms" | Out-File $OSDetectionFile -Append
        
        Write-Host "[+] $TargetHost : TTL=$TTL, Likely OS: $OS" -ForegroundColor Cyan
        
        # Try to get additional info
        try {
            $hostname = [System.Net.Dns]::GetHostByAddress($TargetHost).HostName
            "  Hostname: $hostname" | Out-File $OSDetectionFile -Append
        } catch {}
        
        "" | Out-File $OSDetectionFile -Append
    } catch {
        Write-Host "[-] Could not ping $TargetHost for OS detection" -ForegroundColor Red
    }
}

# ============================================================================
# CHECK FOR COMMON SERVICES
# ============================================================================
Write-Host ""
Write-Host "[*] Checking for common services..." -ForegroundColor Cyan
$ServiceDetectionFile = "$ReconDir\04_service_detection.txt"
"=== SERVICE ENUMERATION ===" | Out-File $ServiceDetectionFile

# Define common services and their ports
$Services = @{
    22   = "SSH (Linux/Unix/Mac)"
    3389 = "RDP (Windows)"
    445  = "SMB (Windows/Linux)"
    80   = "HTTP Web Server"
    443  = "HTTPS Web Server"
    3306 = "MySQL Database"
    5432 = "PostgreSQL Database"
    25   = "SMTP Mail Server"
    53   = "DNS Server"
}

foreach ($TargetHost in $ActiveHosts) {
    "Host: $TargetHost" | Out-File $ServiceDetectionFile -Append
    
    foreach ($Port in $Services.Keys) {
        try {
            $socket = New-Object System.Net.Sockets.TcpClient
            $socket.Connect($TargetHost, $Port, 300)
            if ($socket.Connected) {
                $ServiceName = $Services[$Port]
                "  Port $Port OPEN - $ServiceName" | Out-File $ServiceDetectionFile -Append
                Write-Host "  [$($TargetHost):$($Port)] - $ServiceName" -ForegroundColor Yellow
                $socket.Close()
            }
        } catch {}
    }
    
    "" | Out-File $ServiceDetectionFile -Append
}

# ============================================================================
# NETWORK CONFIGURATION SUMMARY
# ============================================================================
Write-Host ""
Write-Host "[*] Gathering network configuration..." -ForegroundColor Cyan
$NetworkConfigFile = "$ReconDir\05_network_summary.txt"

$Summary = "=== NETWORK RECONNAISSANCE SUMMARY ===`n`nLocal Machine Configuration:`n"
$Summary += "  IP Address: $LocalIP`n"
$Summary += "  Subnet Mask: 255.255.255.0 (/$SubnetMask)`n"
$Summary += "  Network Range: $NetworkPrefix.0/24`n"
$Summary += "  Gateway: $NetworkPrefix.1 (typical)`n`n"
$Summary += "Scan Parameters:`n"
$Summary += "  Ping Sweep Range: Full /24 subnet (192.168.0.2 - 192.168.0.254)`n"
$Summary += "  Host Count Scanned: 253 unique IPs`n"
$Summary += "  Common Ports Scanned: 21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 5432, 8080`n`n"
$Summary += "Total Hosts Discovered: $($ActiveHosts.Count)`n"
if ($ActiveHosts.Count -gt 0) { 
    $Summary += "Hosts: $($ActiveHosts -join ', ')`n" 
}

$Summary | Tee-Object -FilePath $NetworkConfigFile

# ============================================================================
# FINAL REPORT
# ============================================================================
Write-Host ""
Write-Host "[+] Network reconnaissance complete!" -ForegroundColor Green
Write-Host "[+] Results saved to: $ReconDir" -ForegroundColor Green
Write-Host ""
Write-Host "Generated Files:" -ForegroundColor Cyan
Write-Host "  - 01_discovered_hosts.txt     : Ping sweep results"
Write-Host "  - 02_port_scan_results.txt    : Open ports on each host"
Write-Host "  - 03_os_detection.txt         : OS detection based on TTL"
Write-Host "  - 04_service_detection.txt    : Services running on hosts"
Write-Host "  - 05_network_summary.txt      : Network configuration summary"
