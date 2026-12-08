# Script PowerShell pour configurer le démarrage automatique robuste de watchdog_bot au démarrage du système (AtStartup +15s)
# À exécuter en Administrateur.

$Action = New-ScheduledTaskAction -Execute "C:\Agents\target\release\watchdog_bot.exe" -WorkingDirectory "C:\Agents"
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

Write-Host "✅ Tâche planifiée 'WatchdogBotAutostart' configurée avec succès (AtStartup +15s, batterie, durée illimitée, 3 relances) !" -ForegroundColor Green
