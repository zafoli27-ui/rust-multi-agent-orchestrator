# Script de durcissement (moindre privilège) pour migrer WatchdogBotAutostart hors de SYSTEM
# vers un compte Windows dédié aux privilèges minimaux (NE S'EXÉCUTE PAS AUTOMATIQUEMENT).
#
# Usage (PowerShell Administrateur, après validation explicite) :
#   powershell -ExecutionPolicy Bypass -File .\scripts\harden_watchdog_task.ps1 -AccountName "svc_agents"
#
# Notes de sécurité :
# - Le compte cible n'est PAS ajouté au groupe Administrateurs.
# - Il reçoit uniquement les droits NTFS nécessaires sur le dossier du workspace (Modification)
#   et le droit "Ouvrir une session en tant que tâche" (SeBatchLogonRight) attribué par Register-ScheduledTask.

param(
    [Parameter(Mandatory = $false)]
    [string]$AccountName = "svc_agents",

    [Parameter(Mandatory = $false)]
    [string]$TaskName = "WatchdogBotAutostart"
)

$ErrorActionPreference = "Stop"
$WorkspaceDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ExePath = Join-Path $WorkspaceDir "target\release\watchdog_bot.exe"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Error "Ce script doit être exécuté dans un PowerShell en Administrateur."
    exit 1
}

if (-not (Test-Path -LiteralPath $ExePath)) {
    Write-Error "Binaire introuvable : $ExePath. Compile d'abord avec 'cargo build --release -p watchdog_bot'."
    exit 1
}

Write-Host "=== 1. Vérification / création du compte dédié '$AccountName' (sans droits Admin) ===" -ForegroundColor Cyan
$userObj = Get-LocalUser -Name $AccountName -ErrorAction SilentlyContinue
$cred = $null
if (-not $userObj) {
    Write-Host "Création du compte local standard '$AccountName'..." -ForegroundColor Yellow
    $pw = Read-Host "Définis un mot de passe robuste pour le compte dédié '$AccountName'" -AsSecureString
    New-LocalUser `
        -Name $AccountName `
        -Password $pw `
        -FullName "Agents Workspace Service Account" `
        -Description "Compte dédié aux privilèges minimaux pour watchdog_bot / job_agent / chat_bot" `
        -PasswordNeverExpires `
        -UserMayNotChangePassword | Out-Null
    $cred = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$AccountName", $pw)
} else {
    Write-Host "Compte local '$AccountName' déjà présent." -ForegroundColor Green
    $pw = Read-Host "Entre le mot de passe du compte '$AccountName' pour enregistrer la tâche planifiée" -AsSecureString
    $cred = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$AccountName", $pw)
}

# Vérifie que le compte n'est pas membre des Administrateurs locaux
$isInAdmins = (Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like "*\$AccountName" }) -ne $null
if ($isInAdmins) {
    Write-Warning "⚠️ Le compte '$AccountName' est membre du groupe Administrators ! Retire-le pour respecter le moindre privilège."
}

Write-Host "=== 2. Application des permissions NTFS minimales sur $WorkspaceDir ===" -ForegroundColor Cyan
icacls $WorkspaceDir /grant "${AccountName}:(OI)(CI)M" /T /C /Q | Out-Null

Write-Host "=== 3. Migration de la tâche '$TaskName' de SYSTEM vers '$AccountName' (RunLevel Limited) ===" -ForegroundColor Cyan
schtasks /End /TN $TaskName 2>$null | Out-Null
Start-Sleep -Milliseconds 800

$Action = New-ScheduledTaskAction -Execute $ExePath -WorkingDirectory $WorkspaceDir
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Trigger.Delay = "PT15S"
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Settings $Settings `
    -User $cred.UserName `
    -Password $cred.GetNetworkCredential().Password `
    -RunLevel Limited `
    -Force | Out-Null

Write-Host "✅ Tâche '$TaskName' migrée vers le compte dédié '$AccountName' (RunLevel Limited, sans privilèges SYSTEM) !" -ForegroundColor Green
Write-Host "Lance 'Start-ScheduledTask -TaskName $TaskName' puis vérifie avec 'Get-Process watchdog_bot'." -ForegroundColor Cyan
