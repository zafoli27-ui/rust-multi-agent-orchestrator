# Script PowerShell portable pour configurer le démarrage automatique de watchdog_bot (AtStartup +15s)
# À exécuter en Administrateur.

$WorkspaceDir = (Resolve-Path $PSScriptRoot).Path
$ExePath = Join-Path $WorkspaceDir "target\release\watchdog_bot.exe"

if (-not (Test-Path -LiteralPath $ExePath)) {
    Write-Error "Binaire introuvable : $ExePath. Lance d'abord 'cargo build --release -p watchdog_bot'."
    exit 1
}

$Action = New-ScheduledTaskAction -Execute $ExePath -WorkingDirectory $WorkspaceDir
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Trigger.Delay = "PT15S"
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName "WatchdogBotAutostart" -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force

Write-Host "✅ Tâche planifiée 'WatchdogBotAutostart' configurée avec succès pour $WorkspaceDir (AtStartup +15s, batterie, durée illimitée, 3 relances) !" -ForegroundColor Green
