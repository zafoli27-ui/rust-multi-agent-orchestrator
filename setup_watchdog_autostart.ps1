# Script PowerShell pour configurer le démarrage automatique de watchdog_bot au démarrage du système (AtStartup)
$Action = New-ScheduledTaskAction -Execute "C:\Agents\target\release\watchdog_bot.exe" -WorkingDirectory "C:\Agents"
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 365) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName "WatchdogBotAutostart" -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force

Write-Host "✅ Tâche planifiée 'WatchdogBotAutostart' créée avec succès pour watchdog_bot.exe !" -ForegroundColor Green
