# Windows 7 SP1 Bootstrap (Host + Controller) - PowerShell 2.0 Compatible
# Run in an elevated (Administrator) PowerShell prompt on Windows 7 SP1.
#
# Compatibility Notes:
#   1. Tailscale last official Win7 release: v1.44.2 (requires KB4474419 SHA-2 signing update).
#   2. Win32-OpenSSH last Win7 release: v8.9.1.0p1-Beta.
#   3. Parsec Hosting requires Win10+ DXGI Desktop Duplication; Win7 Hosts expose Native RDP (3389)
#      or RustDesk, while Win7 Controllers drive mstsc.exe / RustDesk / Parsec Legacy Client via
#      ts-parsec-dsh's PowerShell 2.0 C# Win32 bridge (Python 3.8.10 supported).

Write-Host "[1/4] Enabling Windows 7 Remote Desktop (TCP 3389)..."
Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 0

Write-Host "[2/4] Configuring Win7 netsh Firewall Rules for Virtual Mesh Subnets..."
netsh advfirewall firewall delete rule name="TsDsh-Win7-SSH" 2>$null | Out-Null
netsh advfirewall firewall delete rule name="TsDsh-Win7-RDP" 2>$null | Out-Null
netsh advfirewall firewall add rule name="TsDsh-Win7-SSH" dir=in action=allow protocol=TCP localport=22 remoteip=100.64.0.0/10,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
netsh advfirewall firewall add rule name="TsDsh-Win7-RDP" dir=in action=allow protocol=TCP localport=3389 remoteip=100.64.0.0/10,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16

Write-Host "[3/4] Checking Win32-OpenSSH v8.9.1.0p1-Beta..."
$sshdExe = "$env:ProgramFiles\OpenSSH-Win64\sshd.exe"
if (-not (Test-Path $sshdExe)) {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [enum]::ToObject([Net.SecurityProtocolType], 3072)
        $zipPath = "$env:TEMP\OpenSSH-Win64.zip"
        $url = "https://github.com/PowerShell/Win32-OpenSSH/releases/download/v8.9.1.0p1-Beta/OpenSSH-Win64.zip"
        Write-Host "Downloading $url ..."
        (New-Object System.Net.WebClient).DownloadFile($url, $zipPath)
        $shell = New-Object -ComObject Shell.Application
        $shell.NameSpace($env:ProgramFiles).CopyHere($shell.NameSpace($zipPath).Items(), 16)
        powershell -ExecutionPolicy Bypass -File "$env:ProgramFiles\OpenSSH-Win64\install-sshd.ps1"
        Start-Service sshd
        Set-Service sshd -StartupType Automatic
    } catch {
        Write-Warning "Auto-download failed ($($_.Exception.Message)). Manually extract OpenSSH-Win64 v8.9.1.0p1-Beta to C:\Program Files\OpenSSH-Win64 and run install-sshd.ps1."
    }
} else {
    Start-Service sshd -ErrorAction SilentlyContinue
    Set-Service sshd -StartupType Automatic
}

Write-Host "[4/4] Recommended Win7 Installers:"
Write-Host "  - Tailscale 1.44.2 : https://pkgs.tailscale.com/stable/tailscale-setup-1.44.2.exe"
Write-Host "  - ZeroTier 1.6.6   : https://download.zerotier.com/RELEASES/1.6.6/dist/"
Write-Host "  - Python 3.8.10    : https://www.python.org/ftp/python/3.8.10/python-3.8.10-amd64.exe"
Write-Host "[+] Windows 7 Host & Controller bootstrap complete."
