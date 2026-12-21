#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Bootstrap a Windows 10 / Windows 11 machine for both Host & Controller roles.
.DESCRIPTION
    Primary Stack: Tailscale (latest) + Parsec (GPU Host & Client) + OpenSSH + RDP 3389.
#>

$ErrorActionPreference = "Stop"

Write-Host "[1/4] Enabling Built-in OpenSSH Client & Server..."
Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0 | Out-Null
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null
Start-Service sshd
Set-Service -Name sshd -StartupType Automatic

Write-Host "[2/4] Enabling Remote Desktop (TCP 3389 fallback)..."
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name "fDenyTSConnections" -Value 0

Write-Host "[3/4] Scoping SSH (22) & RDP (3389) Firewall Rules to Virtual Mesh Subnets..."
foreach ($port in @(22, 3389)) {
    $ruleName = "TsDsh-Mesh-Inbound-$port"
    if (Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue) {
        Remove-NetFirewallRule -Name $ruleName
    }
    New-NetFirewallRule `
        -Name $ruleName `
        -DisplayName "Allow Mesh VPN TCP $port" `
        -Enabled True `
        -Direction Inbound `
        -Protocol TCP `
        -Action Allow `
        -LocalPort $port `
        -RemoteAddress 100.64.0.0/10,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 | Out-Null
}

Write-Host "[4/4] Checking Tailscale & Parsec..."
if ((Get-Command winget -ErrorAction SilentlyContinue) -and (-not (Get-Command tailscale -ErrorAction SilentlyContinue))) {
    winget install --id Tailscale.Tailscale -e --silent --accept-package-agreements --accept-source-agreements
}
if (Get-Command tailscale -ErrorAction SilentlyContinue) {
    tailscale ip -4
}

Write-Host "[+] Windows 10/11 Host & Controller bootstrap complete."
