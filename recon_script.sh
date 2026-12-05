#!/bin/bash
# ============================================================================
# Unix/Linux System Reconnaissance Script (White Hat / Authorized Penetration Testing)
# ============================================================================
# Purpose: Collect system and network information for authorized security assessments
# Usage: chmod +x recon_script.sh && ./recon_script.sh
# ============================================================================

echo "=========================================="
echo "SYSTEM RECONNAISSANCE SCRIPT (Linux/Unix)"
echo "=========================================="
echo "Start Time: $(date)"
echo ""

# Create output directory for results
RECON_DIR="/tmp/Recon_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$RECON_DIR"
echo "[+] Output directory: $RECON_DIR"

# ============================================================================
# 1. SYSTEM INFORMATION GATHERING
# ============================================================================
echo ""
echo "[*] Gathering System Information..." 
{
    echo "=== SYSTEM INFORMATION ==="
    echo "HOSTNAME: $(hostname)"
    echo "CURRENT USER: $(whoami)"
    echo "UID: $(id -u), GID: $(id -g)"
    echo "OS INFORMATION:"
    uname -a
    echo ""
    echo "KERNEL VERSION: $(uname -r)"
    echo "SYSTEM UPTIME:"
    uptime
    echo ""
    echo "PROCESSOR INFO: $(nproc) cores"
    cat /proc/cpuinfo 2>/dev/null | grep "model name" | head -1
    echo ""
    echo "MEMORY INFO:"
    free -h 2>/dev/null || vm_stat
    echo ""
    echo "CURRENT WORKING DIRECTORY: $(pwd)"
} | tee "$RECON_DIR/01_system_info.txt"

# ============================================================================
# 2. NETWORK CONFIGURATION GATHERING
# ============================================================================
echo ""
echo "[*] Gathering Network Configuration..."
{
    echo "=== NETWORK CONFIGURATION ==="
    echo "IP CONFIGURATION:"
    ip addr 2>/dev/null || ifconfig
    echo ""
    echo "NETWORK ROUTES:"
    ip route 2>/dev/null || route -n
    echo ""
    echo "DNS CONFIGURATION:"
    cat /etc/resolv.conf 2>/dev/null || scutil --dns
} | tee "$RECON_DIR/02_network_config.txt"

# ============================================================================
# 3. USER AND PRIVILEGE INFORMATION
# ============================================================================
echo "[*] Gathering User and Privilege Information..."
{
    echo "=== CURRENT USER INFORMATION ==="
    id
    echo ""
    echo "SUDO PRIVILEGES:"
    sudo -l 2>/dev/null || echo "Unable to check sudo privileges"
    echo ""
    echo "LOCAL USERS:"
    cat /etc/passwd | cut -d: -f1,3,6 | column -t -s: 2>/dev/null || cat /etc/passwd
    echo ""
    echo "LOCAL GROUPS:"
    cat /etc/group | cut -d: -f1,3 | column -t -s: 2>/dev/null || cat /etc/group
} | tee "$RECON_DIR/03_user_privileges.txt"

# ============================================================================
# 4. DISK AND STORAGE INFORMATION
# ============================================================================
echo "[*] Gathering Disk and Storage Information..."
{
    echo "=== DISK AND STORAGE ==="
    df -h
    echo ""
    echo "MOUNTED FILESYSTEMS:"
    mount | grep -E "^/dev" || mount
    echo ""
    echo "PARTITION INFO:"
    lsblk 2>/dev/null || fdisk -l 2>/dev/null | head -50
} | tee "$RECON_DIR/04_disk_info.txt"

# ============================================================================
# 5. RUNNING PROCESSES
# ============================================================================
echo "[*] Gathering Running Processes..."
{
    echo "=== TOP 30 PROCESSES BY MEMORY ==="
    ps aux --sort=-%mem | head -31
} | tee "$RECON_DIR/05_running_processes.txt"

# ============================================================================
# 6. NETWORK CONNECTIONS AND LISTENING PORTS
# ============================================================================
echo "[*] Gathering Network Connections..."
{
    echo "=== LISTENING PORTS ==="
    netstat -tlnp 2>/dev/null || ss -tlnp 2>/dev/null || netstat -tlnp
    echo ""
    echo "=== ALL NETWORK CONNECTIONS ==="
    netstat -an 2>/dev/null || ss -an
} | tee "$RECON_DIR/06_network_connections.txt"

# ============================================================================
# 7. SERVICES/DAEMONS STATUS
# ============================================================================
echo "[*] Gathering Service Information..."
{
    echo "=== RUNNING SERVICES ==="
    if command -v systemctl &> /dev/null; then
        systemctl list-units --type=service --state=running --all --no-legend | awk '{print $1}'
    else
        service --status-all 2>/dev/null || ps aux
    fi
} | tee "$RECON_DIR/07_services.txt"

# ============================================================================
# 8. INSTALLED SOFTWARE/PACKAGES
# ============================================================================
echo "[*] Gathering Installed Software..."
{
    echo "=== INSTALLED PACKAGES ==="
    if command -v dpkg &> /dev/null; then
        echo "=== DEB Packages (via dpkg) ==="
        dpkg -l | tail -30
    fi
    if command -v rpm &> /dev/null; then
        echo "=== RPM Packages (via rpm) ==="
        rpm -qa | sort | tail -30
    fi
    if command -v brew &> /dev/null; then
        echo "=== Brew Packages ==="
        brew list
    fi
} | tee "$RECON_DIR/08_installed_software.txt"

# ============================================================================
# 9. FIREWALL CONFIGURATION
# ============================================================================
echo "[*] Gathering Firewall Configuration..."
{
    echo "=== FIREWALL STATUS ==="
    if command -v ufw &> /dev/null; then
        ufw status
    elif command -v firewall-cmd &> /dev/null; then
        firewall-cmd --list-all
    elif [ -f /etc/iptables/rules.v4 ]; then
        cat /etc/iptables/rules.v4 | head -50
    else
        echo "No standard firewall detected"
    fi
} | tee "$RECON_DIR/09_firewall.txt"

# ============================================================================
# 10. SCHEDULED TASKS
# ============================================================================
echo "[*] Gathering Scheduled Tasks..."
{
    echo "=== CRON JOBS (Current User) ==="
    crontab -l 2>/dev/null || echo "No crontab for $(whoami)"
    echo ""
    echo "=== SYSTEM CRON JOBS ==="
    cat /etc/crontab 2>/dev/null || echo "Unable to read system crontab"
    echo ""
    echo "=== SYSTEMD TIMERS ==="
    systemctl list-timers 2>/dev/null || echo "Systemd not available"
} | tee "$RECON_DIR/10_scheduled_tasks.txt"

# ============================================================================
# 11. ENVIRONMENT VARIABLES
# ============================================================================
echo "[*] Gathering Environment Variables..."
{
    echo "=== ENVIRONMENT VARIABLES ==="
    env | sort
} | tee "$RECON_DIR/11_environment_variables.txt"

# ============================================================================
# 12. SSH CONFIGURATION
# ============================================================================
echo "[*] Gathering SSH Configuration..."
{
    echo "=== SSH CONFIGURATION ==="
    if [ -f /etc/ssh/sshd_config ]; then
        echo "SSH Server Configuration:"
        cat /etc/ssh/sshd_config | grep -v "^#" | grep -v "^$"
    fi
    echo ""
    echo "=== SSH AUTHORIZED KEYS ==="
    if [ -f ~/.ssh/authorized_keys ]; then
        cat ~/.ssh/authorized_keys
    else
        echo "No authorized_keys file found"
    fi
} | tee "$RECON_DIR/12_ssh_config.txt"

# ============================================================================
# 13. SUDO USAGE LOG
# ============================================================================
echo "[*] Gathering Sudo Usage..."
{
    echo "=== SUDO USAGE HISTORY ==="
    if [ -f /var/log/auth.log ]; then
        grep sudo /var/log/auth.log 2>/dev/null | tail -20
    elif [ -f /var/log/sudo.log ]; then
        tail -20 /var/log/sudo.log
    elif [ -f /var/log/secure ]; then
        grep sudo /var/log/secure 2>/dev/null | tail -20
    else
        echo "Sudo logs not accessible"
    fi
} | tee "$RECON_DIR/13_sudo_usage.txt"

# ============================================================================
# 14. FILE SYSTEM PERMISSIONS AND SETUID BINARIES
# ============================================================================
echo "[*] Gathering Special File Permissions..."
{
    echo "=== SETUID BINARIES ==="
    find / -perm /4000 2>/dev/null | head -20
    echo ""
    echo "=== WRITEABLE DIRECTORIES IN /tmp ==="
    find /tmp -type d -writable 2>/dev/null | head -10
    echo ""
    echo "=== World WRITABLE FILES IN /etc ==="
    find /etc -type f -perm -002 2>/dev/null | head -10
} | tee "$RECON_DIR/14_special_permissions.txt"

# ============================================================================
# 15. LOADED KERNEL MODULES (if applicable)
# ============================================================================
echo "[*] Gathering Kernel Information..."
{
    echo "=== LOADED KERNEL MODULES ==="
    lsmod 2>/dev/null | head -20
    echo ""
    echo "=== KERNEL PARAMETERS ==="
    sysctl -a 2>/dev/null | head -30
} | tee "$RECON_DIR/15_kernel_info.txt"

# ============================================================================
# 16. SUMMARY REPORT
# ============================================================================
{
    echo "============================================================="
    echo "                    RECONNAISSANCE SUMMARY"
    echo "============================================================="
    echo "Hostname             : $(hostname)"
    echo "Current User         : $(whoami)"
    echo "Scan Time            : $(date)"
    echo "Recon Directory      : $RECON_DIR"
    echo ""
    echo "KEY FINDINGS:"
    echo "- User ID            : $(id -u)"
    echo "- Is Root            : $([ $(id -u) -eq 0 ] && echo 'Yes' || echo 'No')"
    echo "- OS                 : $(uname -s)"
    echo "- Kernel             : $(uname -r)"
    echo "- Network Adapters   : $(ip link 2>/dev/null | grep "^[0-9]" | wc -l || ifconfig | grep "^[a-z]" | wc -l)"
    echo "- Running Processes  : $(ps aux | wc -l)"
    echo ""
    echo "FILES GENERATED:"
    ls -1 "$RECON_DIR" | sed 's/^/  - /'
    echo "============================================================="
} | tee "$RECON_DIR/00_SUMMARY.txt"

echo ""
echo "[+] Reconnaissance complete!"
echo "[+] All output files saved to: $RECON_DIR"
echo "[+] To review the summary, run: cat $RECON_DIR/00_SUMMARY.txt"
