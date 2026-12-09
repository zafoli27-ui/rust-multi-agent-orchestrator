# Script de diagnostic et de réparation robuste de la tâche planifiée WatchdogBotAutostart
# Portable (résolution dynamique du workspace via $PSScriptRoot).
# À exécuter dans un terminal PowerShell en tant qu'Administrateur.

$ErrorActionPreference = "Stop"
$TaskName = "WatchdogBotAutostart"
$WorkspaceDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ExePath = Join-Path $WorkspaceDir "target\release\watchdog_bot.exe"

# Vérification des privilèges Administrateur
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Error "Ce script doit être exécuté en tant qu'Administrateur (clic droit -> Exécuter en tant qu'administrateur)."
    exit 1
}

Write-Host "Workspace résolu : $WorkspaceDir" -ForegroundColor Cyan

Write-Host "=== 1. Diagnostic de la tâche existante ===" -ForegroundColor Cyan
schtasks /Query /TN $TaskName /V /FO LIST 2>&1 | Write-Host

Write-Host "`n=== 2. Derniers événements TaskScheduler pour $TaskName ===" -ForegroundColor Cyan
$events = Get-WinEvent -LogName "Microsoft-Windows-TaskScheduler/Operational" -MaxEvents 400 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -like "*$TaskName*" } |
    Select-Object -First 8 TimeCreated, Id, LevelDisplayName, Message
if ($events) {
    $events | Format-List
} else {
    Write-Host "Aucun événement récent trouvé dans Microsoft-Windows-TaskScheduler/Operational." -ForegroundColor Yellow
}

if (-not (Test-Path -LiteralPath $ExePath)) {
    Write-Error "Binaire introuvable : $ExePath. Lance d'abord 'cargo build --release -p watchdog_bot'."
    exit 1
}

Write-Host "`n=== 3. Arrêt propre de l'instance précédente (si active) ===" -ForegroundColor Cyan
schtasks /End /TN $TaskName 2>$null | Out-Null
$existing = Get-Process -Name "watchdog_bot" -ErrorAction SilentlyContinue
if ($existing) {
    Stop-Process -Name "watchdog_bot" -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 800
}

Write-Host "=== 4. Reconfiguration robuste de $TaskName (AtStartup +15s, batterie, sans limite) ===" -ForegroundColor Cyan
$Action = New-ScheduledTaskAction -Execute $ExePath -WorkingDirectory $WorkspaceDir

$Trigger = New-ScheduledTaskTrigger -AtStartup
$Trigger.Delay = "PT15S"

$Principal = New-ScheduledTaskPrincipal `
    -UserId "SYSTEM" `
    -LogonType ServiceAccount `
    -RunLevel Highest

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
    -Principal $Principal `
    -Settings $Settings `
    -Force | Out-Null

Write-Host "✅ Tâche '$TaskName' reconfigurée avec succès !" -ForegroundColor Green

Write-Host "`n=== 5. Lancement immédiat et vérification ===" -ForegroundColor Cyan
Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 2

$proc = Get-Process -Name "watchdog_bot" -ErrorAction SilentlyContinue
if ($proc) {
    Write-Host "🟢 watchdog_bot.exe est ACTIF (PID: $($proc.Id -join ', ')) !" -ForegroundColor Green
} else {
    Write-Warning "🔴 watchdog_bot.exe n'apparaît pas encore. Vérifie $WorkspaceDir\watchdog_startup.log et le Planificateur de tâches."
}

schtasks /Query /TN $TaskName /V /FO LIST | Select-String -Pattern "TaskName|Status|Last Run|Last Result|Next Run|Task To Run|Start In|Schedule Type"
