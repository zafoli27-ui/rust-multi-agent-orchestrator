# Script de sauvegarde GitHub avec garde-fou OpSec bloquant et vérification Cargo
# Usage : powershell -ExecutionPolicy Bypass -File C:\Agents\scripts\push_github.ps1 [-Message "..."]

param(
    [string]$Message = "chore: mise a jour workspace agents"
)

$ErrorActionPreference = "Continue"
$env:GIT_TERMINAL_PROMPT = "0"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $RepoRoot

Write-Host "=== 1. Contrôle OpSec bloquant ===" -ForegroundColor Cyan

$forbiddenPatterns = @(
    '(^|/|\\)\.env$',
    '(^|/|\\)\.env\.(?!example$)',
    '\.env$',
    'contexte(/|\\)profil\.md$',
    'contexte(/|\\)criteres\.md$',
    'contexte(/|\\)instructions\.md$',
    'contexte(/|\\)cv_master\.json$',
    'contexte(/|\\)cv_base.*\.pdf$',
    '\.(db|db-wal|db-shm|sqlite|sqlite3)$',
    'output(/|\\).*\.pdf$'
)

function Test-ForbiddenPath([string]$PathToCheck) {
    $norm = $PathToCheck.Trim().Trim('"')
    if ($norm -eq ".env.example" -or $norm.EndsWith(".example.md") -or $norm.EndsWith(".example.json")) {
        return $false
    }
    foreach ($pat in $forbiddenPatterns) {
        if ($norm -match $pat) {
            return $true
        }
    }
    return $false
}

$violations = New-Object System.Collections.Generic.List[string]

$statusLines = git status --porcelain --untracked-files=all 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Error "OpSec/Git : impossible d'exécuter git status."
    exit 1
}
foreach ($line in $statusLines) {
    if ([string]::IsNullOrWhiteSpace($line) -or $line.Length -lt 4) { continue }
    $filePath = $line.Substring(3).Trim()
    if ($filePath -like "* -> *") {
        $filePath = ($filePath -split " -> ")[-1].Trim()
    }
    if (Test-ForbiddenPath $filePath) {
        $violations.Add("git status -> $filePath")
    }
}

$trackedFiles = git ls-files 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Error "OpSec/Git : impossible d'exécuter git ls-files."
    exit 1
}
foreach ($tf in $trackedFiles) {
    if (Test-ForbiddenPath $tf) {
        $violations.Add("git ls-files -> $tf")
    }
}

# Scan rapide anti-fuite de tokens Telegram dans les fichiers suivis
foreach ($tf in $trackedFiles) {
    if (Test-Path -LiteralPath $tf) {
        $tokenMatch = Select-String -Path $tf -Pattern 'bot[0-9]{8,}:[A-Za-z0-9_-]{25,}|TELEGRAM_[A-Z_]+=[0-9]{7,}:' -ErrorAction SilentlyContinue
        if ($tokenMatch) {
            $violations.Add("secret potentiel détecté dans $tf")
        }
    }
}

if ($violations.Count -gt 0) {
    Write-Host "❌ BLOCAGE OPSEC : fichiers ou secrets sensibles détectés !" -ForegroundColor Red
    foreach ($v in $violations) {
        Write-Host "  - $v" -ForegroundColor Red
    }
    Write-Host "Push annulé. Corrige .gitignore ou retire ces fichiers avant de réessayer." -ForegroundColor Red
    exit 1
}

Write-Host "✅ Contrôle OpSec validé : aucun fichier sensible ni secret détecté." -ForegroundColor Green

Write-Host "`n=== 2. Vérification compilation Cargo (cargo check --workspace) ===" -ForegroundColor Cyan
$cargoOut = & cargo check --workspace 2>&1
$cargoExit = $LASTEXITCODE
$cargoOut | ForEach-Object { Write-Host $_ }
if ($cargoExit -ne 0) {
    Write-Host "❌ Échec de cargo check --workspace. Push annulé." -ForegroundColor Red
    exit 1
}
Write-Host "✅ Compilation workspace validée." -ForegroundColor Green

Write-Host "`n=== 3. Commit & Push vers origin ===" -ForegroundColor Cyan
& git add -A 2>&1 | ForEach-Object { Write-Host $_ }
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Échec de git add -A." -ForegroundColor Red
    exit 1
}

# Double contrôle OpSec sur l'index stagé avant commit
$stagedFiles = & git diff --cached --name-only 2>&1
foreach ($sf in $stagedFiles) {
    if (Test-ForbiddenPath "$sf") {
        & git reset HEAD -- "$sf" | Out-Null
        Write-Host "❌ BLOCAGE OPSEC sur fichier stagé : $sf. Push annulé." -ForegroundColor Red
        exit 1
    }
}

$hasChanges = $false
& git diff --cached --quiet
if ($LASTEXITCODE -ne 0) {
    $hasChanges = $true
    $commitOut = & git commit -m $Message 2>&1
    $commitExit = $LASTEXITCODE
    $commitOut | ForEach-Object { Write-Host $_ }
    if ($commitExit -ne 0) {
        Write-Host "❌ Échec de git commit." -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "ℹ️ Aucun nouveau changement local à committer (synchronisation du push uniquement)." -ForegroundColor Yellow
}

$pushOut = & git push -u origin HEAD 2>&1
$pushExit = $LASTEXITCODE
$pushOut | ForEach-Object { Write-Host $_ }
if ($pushExit -ne 0) {
    Write-Host "❌ Échec de git push -u origin HEAD." -ForegroundColor Red
    exit 1
}

$shortHash = (git rev-parse --short HEAD).Trim()
if ($hasChanges) {
    Write-Host "✅ Push GitHub réussi ! Commit $shortHash envoyé vers origin." -ForegroundColor Green
} else {
    Write-Host "✅ Dépôt synchronisé avec origin (HEAD: $shortHash)." -ForegroundColor Green
}
exit 0
