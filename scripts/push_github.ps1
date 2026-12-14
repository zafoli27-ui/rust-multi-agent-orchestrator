# Script de sauvegarde GitHub avec garde-fou OpSec bloquant et vérification Cargo
# Compatible exécution utilisateur ET compte SYSTEM (WatchdogBotAutostart).
# Usage : powershell -ExecutionPolicy Bypass -File C:\Agents\scripts\push_github.ps1 [-Message "..."] [-CheckOnly]

param(
    [string]$Message = "chore: mise a jour workspace agents",
    [switch]$CheckOnly
)

$ErrorActionPreference = "Continue"
$env:GIT_TERMINAL_PROMPT = "0"

# Force l'encodage UTF-8 pour un affichage propre dans Telegram (évite les '')
try {
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
} catch {}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$RepoRootGit = $RepoRoot -replace '\\', '/'
Set-Location $RepoRoot

# Résolution explicite de git.exe et cargo.exe (utile sous le compte SYSTEM)
function Resolve-Bin([string]$Name, [string[]]$Fallbacks) {
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in $Fallbacks) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    return $Name
}

$GitBin = Resolve-Bin "git" @(
    "C:\Program Files\Git\cmd\git.exe",
    "C:\Program Files\Git\bin\git.exe",
    "C:\Program Files (x86)\Git\cmd\git.exe"
)
$cargoFallbacks = New-Object System.Collections.Generic.List[string]
if ($env:CARGO_HOME) { $cargoFallbacks.Add((Join-Path $env:CARGO_HOME "bin\cargo.exe")) }
if ($env:USERPROFILE) { $cargoFallbacks.Add((Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe")) }
if (Test-Path -LiteralPath "C:\Users") {
    Get-ChildItem -Path "C:\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $cand = Join-Path $_.FullName ".cargo\bin\cargo.exe"
        if (Test-Path -LiteralPath $cand) { $cargoFallbacks.Add($cand) }
    }
}
$CargoBin = Resolve-Bin "cargo" $cargoFallbacks.ToArray()
# Ajoute le dossier cargo/rustc au PATH si manquant sous SYSTEM
$cargoDir = Split-Path -Parent $CargoBin
if ($cargoDir -and (Test-Path -LiteralPath $cargoDir) -and ($env:PATH -notlike "*$cargoDir*")) {
    $env:PATH = "$cargoDir;$env:PATH"
}

# Exécute Git avec safe.directory pour éviter 'dubious ownership' sous SYSTEM
function Invoke-Git {
    param([string[]]$GitArgs)
    & $GitBin -c "safe.directory=$RepoRootGit" @GitArgs 2>&1
}

# Charge uniquement GITHUB_TOKEN depuis .env si présent (jamais affiché ni loggé)
function Get-DotEnvValue([string]$Key) {
    $envPath = Join-Path $RepoRoot ".env"
    if (-not (Test-Path -LiteralPath $envPath)) { return $null }
    foreach ($rawLine in [System.IO.File]::ReadAllLines($envPath)) {
        $line = $rawLine.Trim()
        if ($line.StartsWith("#") -or -not $line.Contains("=")) { continue }
        $idx = $line.IndexOf("=")
        $k = $line.Substring(0, $idx).Trim()
        if ($k -eq $Key) {
            return $line.Substring($idx + 1).Trim().Trim('"').Trim("'")
        }
    }
    return $null
}

Write-Output "=== 1. Contrôle OpSec bloquant ==="

$forbiddenPatterns = @(
    '(^|/|\\)\.env$',
    '(^|/|\\)\.env\.(?!example$)',
    '\.env$',
    'contexte(/|\\)profil\.md$',
    'contexte(/|\\)criteres\.md$',
    'contexte(/|\\)instructions\.md$',
    'contexte(/|\\)cv_master\.json$',
    'contexte(/|\\)cv_base.*\.pdf$',
    'spontaneous_mail_agent(/|\\)profile_highlights\.json$',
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

$statusLines = Invoke-Git @("status", "--porcelain", "--untracked-files=all")
if ($LASTEXITCODE -ne 0) {
    Write-Output "❌ OpSec/Git : impossible d'exécuter git status."
    $statusLines | ForEach-Object { Write-Output "  $_" }
    exit 1
}
foreach ($line in $statusLines) {
    $s = "$line"
    if ([string]::IsNullOrWhiteSpace($s) -or $s.Length -lt 4) { continue }
    $filePath = $s.Substring(3).Trim()
    if ($filePath -like "* -> *") {
        $filePath = ($filePath -split " -> ")[-1].Trim()
    }
    if (Test-ForbiddenPath $filePath) {
        $violations.Add("git status -> $filePath")
    }
}

$trackedFiles = Invoke-Git @("ls-files")
if ($LASTEXITCODE -ne 0) {
    Write-Output "❌ OpSec/Git : impossible d'exécuter git ls-files."
    $trackedFiles | ForEach-Object { Write-Output "  $_" }
    exit 1
}
foreach ($tf in $trackedFiles) {
    $tfStr = "$tf"
    if (Test-ForbiddenPath $tfStr) {
        $violations.Add("git ls-files -> $tfStr")
    }
}

# Scan rapide anti-fuite de tokens Telegram ou PAT GitHub dans les fichiers suivis
foreach ($tf in $trackedFiles) {
    $tfStr = "$tf"
    if (Test-Path -LiteralPath $tfStr) {
        $tokenMatch = Select-String -Path $tfStr -Pattern 'bot[0-9]{8,}:[A-Za-z0-9_-]{25,}|TELEGRAM_[A-Z_]+=[0-9]{7,}:|github_pat_[A-Za-z0-9_]{20,}|ghp_[A-Za-z0-9]{20,}' -ErrorAction SilentlyContinue
        if ($tokenMatch) {
            $violations.Add("secret potentiel détecté dans $tfStr")
        }
    }
}

if ($violations.Count -gt 0) {
    Write-Output "❌ BLOCAGE OPSEC : fichiers ou secrets sensibles détectés !"
    foreach ($v in $violations) {
        Write-Output "  - $v"
    }
    Write-Output "Push annulé. Corrige .gitignore ou retire ces fichiers avant de réessayer."
    exit 1
}

Write-Output "✅ Contrôle OpSec validé : aucun fichier sensible ni secret détecté."

Write-Output "`n=== 2. Vérification compilation Cargo (cargo check --workspace) ==="
$cargoOut = & $CargoBin check --workspace 2>&1
$cargoExit = $LASTEXITCODE
if ($cargoExit -ne 0) {
    $cargoOut | ForEach-Object { Write-Output "$_" }
    Write-Output "❌ Échec de cargo check --workspace. Push annulé."
    exit 1
}
Write-Output "✅ Compilation workspace validée."

if ($CheckOnly) {
    Write-Output "`n✅ Mode -CheckOnly : contrôle OpSec et compilation validés sans commit ni push."
    exit 0
}

Write-Output "`n=== 3. Commit & Push vers origin ==="
$addOut = Invoke-Git @("add", "-A")
if ($LASTEXITCODE -ne 0) {
    $addOut | ForEach-Object { Write-Output "$_" }
    Write-Output "❌ Échec de git add -A."
    exit 1
}

# Double contrôle OpSec sur l'index stagé avant commit
$stagedFiles = Invoke-Git @("diff", "--cached", "--name-only")
foreach ($sf in $stagedFiles) {
    $sfStr = "$sf"
    if (Test-ForbiddenPath $sfStr) {
        Invoke-Git @("reset", "HEAD", "--", $sfStr) | Out-Null
        Write-Output "❌ BLOCAGE OPSEC sur fichier stagé : $sfStr. Push annulé."
        exit 1
    }
}

$hasChanges = $false
Invoke-Git @("diff", "--cached", "--quiet") | Out-Null
if ($LASTEXITCODE -ne 0) {
    $hasChanges = $true
    $commitOut = Invoke-Git @("commit", "-m", $Message)
    $commitExit = $LASTEXITCODE
    if ($commitExit -ne 0) {
        $commitOut | ForEach-Object { Write-Output "$_" }
        Write-Output "❌ Échec de git commit."
        exit 1
    }
} else {
    Write-Output "ℹ️ Aucun nouveau changement local à committer."
}

# Support d'un GITHUB_TOKEN optionnel dans .env pour l'authentification sous SYSTEM
# Le jeton est transmis uniquement via variables d'environnement Git temporaires (jamais dans argv)
$ghToken = Get-DotEnvValue "GITHUB_TOKEN"
if (-not [string]::IsNullOrWhiteSpace($ghToken)) {
    $basicB64 = [Convert]::ToBase64String([System.Text.Encoding]::ASCII.GetBytes("x-access-token:$ghToken"))
    try {
        $env:GIT_CONFIG_COUNT = "1"
        $env:GIT_CONFIG_KEY_0 = "http.https://github.com/.extraheader"
        $env:GIT_CONFIG_VALUE_0 = "AUTHORIZATION: basic $basicB64"
        $pushOut = Invoke-Git @("push", "-u", "origin", "HEAD")
        $pushExit = $LASTEXITCODE
    } finally {
        Remove-Item Env:GIT_CONFIG_COUNT, Env:GIT_CONFIG_KEY_0, Env:GIT_CONFIG_VALUE_0 -ErrorAction SilentlyContinue
        $basicB64 = $null
        $ghToken = $null
    }
} else {
    $pushOut = Invoke-Git @("push", "-u", "origin", "HEAD")
    $pushExit = $LASTEXITCODE
}

if ($pushExit -ne 0) {
    # Filtre toute trace potentielle de header/token avant affichage
    $pushOut | ForEach-Object {
        $line = "$_"
        if ($line -notmatch 'AUTHORIZATION:|x-access-token:|ghp_|github_pat_') {
            Write-Output $line
        }
    }
    Write-Output "❌ Échec de git push (si lancé depuis Watchdog/SYSTEM, ajoute un fine-grained PAT dans GITHUB_TOKEN de .env)."
    exit 1
}

$shortHash = (Invoke-Git @("rev-parse", "--short", "HEAD") | Select-Object -First 1).ToString().Trim()
if ($hasChanges) {
    Write-Output "✅ Push GitHub réussi ! Commit $shortHash envoyé vers origin."
} else {
    Write-Output "✅ Dépôt synchronisé avec origin (HEAD: $shortHash)."
}
exit 0
