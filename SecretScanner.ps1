<#
.SYNOPSIS
    Secret / sensitive information scanner
.DESCRIPTION
    Scans files for 20+ patterns including cloud provider keys, API tokens,
    private keys, passwords, JWTs, and connection strings. Generates an
    HTML report with findings grouped by pattern type.
.PARAMETER Path
    Directory to scan (default: current directory).
.PARAMETER ReportDir
    Directory for HTML report output (default: .\Reports).
.PARAMETER Recurse
    Scan subdirectories recursively (default: true).
.PARAMETER HTML
    Generate an HTML report.
.PARAMETER Quiet
    Suppress console output.
.EXAMPLE
    .\SecretScanner.ps1 -Path .\src -HTML
.EXAMPLE
    .\SecretScanner.ps1 -Path C:\Projects -Recurse -Quiet
#>
param(
    [string]$Path = ".",
    [string]$ReportDir = "$PSScriptRoot\Reports",
    [switch]$Recurse = $true,
    [switch]$HTML,
    [switch]$Quiet
)

$patterns = @(
    @{Name = "AWS Access Key"; Regex = '(?i)AKIA[0-9A-Z]{16}'},
    @{Name = "AWS Secret Key"; Regex = '(?i)["'"'"']?(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}["'"'"']?'},
    @{Name = "Azure Connection String"; Regex = '(?i)(DefaultEndpointsProtocol|AccountName|AccountKey|BlobEndpoint|QueueEndpoint|TableEndpoint|FileEndpoint).*;'},
    @{Name = "Azure Service Principal"; Regex = '(?i)["'"'"']?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}["'"'"']?'},
    @{Name = "GitHub Token"; Regex = '(?i)(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}'},
    @{Name = "GitLab Token"; Regex = '(?i)glpat-[A-Za-z0-9\-_]{20,}'},
    @{Name = "Slack Token"; Regex = '(?i)xox[baprs]-[0-9a-zA-Z\-]{10,}'},
    @{Name = "Discord Token"; Regex = '(?i)[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}'},
    @{Name = "Generic API Key"; Regex = '(?i)(api[_-]?key|apikey|api_secret|apiSecret)["'"'"']?\s*[:=]\s*["'"'"']?[A-Za-z0-9_\-]{16,}["'"'"']?'},
    @{Name = "JWT Token"; Regex = 'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}'},
    @{Name = "Private Key (RSA/DSA/EC)"; Regex = '-----BEGIN\s?(RSA|DSA|EC|OPENSSH|PGP)?\s?PRIVATE KEY-----'},
    @{Name = "Password Field"; Regex = '(?i)(password|passwd|pwd|pass)["'"'"']?\s*[:=]\s*["'"'"']?[^"'"'"'\s]{8,}["'"'"']?'},
    @{Name = "Connection String"; Regex = '(?i)(connection[\s_]?string|connstr)["'"'"']?\s*[:=]\s*["'"'"']?[^"'"'"']+["'"'"']?'},
    @{Name = "Google OAuth/Service Account"; Regex = '(?i)["'"'"']?[0-9]+-[0-9a-z]+\.apps\.googleusercontent\.com["'"'"']?'},
    @{Name = "Heroku API Key"; Regex = '(?i)["'"'"']?[hH][eE][rR][oO][kK][uU].*[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}["'"'"']?'},
    @{Name = "Twitter/ X API"; Regex = '(?i)["'"'"']?[0-9a-zA-Z]{18,25}["'"'"']?\s*[:=]\s*["'"'"']?[0-9a-zA-Z]{35,50}["'"'"']?'},
    @{Name = "NPM Token"; Regex = '(?i)npm_[A-Za-z0-9]{36}'},
    @{Name = "PEM Certificate"; Regex = '-----BEGIN CERTIFICATE-----'},
    @{Name = "Docker Config Auth"; Regex = '(?i)"auth":\s*"[A-Za-z0-9+/=]{30,}"'},
    @{Name = "JIRA Token"; Regex = '(?i)["'"'"']?[A-Z][A-Z0-9]+-[A-Z][A-Z0-9]+["'"'"']?\s*[:=]\s*["'"'"']?[A-Za-z0-9_\-]{20,}["'"'"']?'}
)

$excludeDirs = @('.git', 'node_modules', 'packages', 'bin', 'obj', '.vs', '.svn', '.hg', '.terraform', '.serverless', 'vendor', '.next', '.nuxt', 'dist', 'build')
$excludeExts = @('.dll', '.exe', '.pdb', '.bin', '.dat', '.jpg', '.jpeg', '.png', '.gif', '.ico', '.svg', '.woff', '.woff2', '.ttf', '.eot', '.pdf', '.zip', '.7z', '.rar', '.tar', '.gz')

$results = @()
$filesScanned = 0
$secretsFound = 0

function Write-Log {
    param([string]$Msg, [string]$Color = "Gray")
    if (-not $Quiet) { Write-Host $Msg -ForegroundColor $Color }
}

function New-HtmlReport {
    param([array]$Findings)
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $reportPath = "$ReportDir\SecretScan_$timestamp.html"

    $rows = ""
    $grouped = $Findings | Group-Object PatternName
    foreach ($g in $grouped) {
        $count = $g.Count
        $severity = if ($count -ge 10) { "High" } elseif ($count -ge 3) { "Medium" } else { "Low" }
        $color = @{High = "#dc3545"; Medium = "#ffc107"; Low = "#28a745"}
        foreach ($f in $g.Group) {
            $relPath = if ($f.FilePath.Length -gt 80) { "..." + $f.FilePath.Substring($f.FilePath.Length - 77) } else { $f.FilePath }
            $safeLine = [System.Net.WebUtility]::HtmlEncode($f.Line.Trim())
            $rows += "<tr><td>$($f.PatternName)</td><td><code>$relPath</code></td><td>$($f.LineNumber)</td><td><code>$safeLine</code></td></tr>`n"
        }
    }

    $html = @"
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><title>Secret Scanner Report</title>
<style>
body { font-family:'Segoe UI',sans-serif; background:#f5f5f5; padding:20px; color:#333; }
.container { max-width:1200px; margin:0 auto; }
.header { background:linear-gradient(135deg,#b71c1c,#c62828); color:white; padding:20px; border-radius:8px; margin-bottom:20px; }
.header h1 { margin:0; font-size:24px; }
.header .meta { margin-top:8px; opacity:0.9; font-size:13px; }
.stats { display:flex; gap:15px; margin-bottom:20px; }
.stat { background:white; padding:15px 25px; border-radius:8px; box-shadow:0 1px 3px rgba(0,0,0,0.1); text-align:center; flex:1; }
.stat .num { font-size:28px; font-weight:bold; }
.stat .lbl { font-size:12px; color:#6c757d; }
table { width:100%; border-collapse:collapse; background:white; border-radius:8px; overflow:hidden; box-shadow:0 1px 3px rgba(0,0,0,0.1); }
th { background:#f8f9fa; padding:12px; text-align:left; border-bottom:2px solid #dee2e6; font-size:13px; }
td { padding:10px 12px; border-bottom:1px solid #eee; font-size:13px; }
code { background:#f8f9fa; padding:2px 6px; border-radius:3px; font-size:12px; word-break:break-all; }
.footer { text-align:center; padding:20px; color:#6c757d; font-size:12px; }
</style></head>
<body>
<div class="container">
<div class="header">
<h1>Secret Scanner Report</h1>
<div class="meta">Target: $Path | Scanned: $filesScanned files | Found: $secretsFound potential secrets | Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</div>
</div>
<div class="stats">
<div class="stat"><div class="num" style="color:#dc3545">$secretsFound</div><div class="lbl">Secrets Found</div></div>
<div class="stat"><div class="num" style="color:#007bff">$filesScanned</div><div class="lbl">Files Scanned</div></div>
<div class="stat"><div class="num" style="color:#6c757d">$($grouped.Count)</div><div class="lbl">Pattern Types</div></div>
</div>
<table>
<tr><th>Pattern</th><th>File</th><th>Line</th><th>Match</th></tr>
$rows
</table>
<div class="footer">SecretScanner.ps1 — Always verify findings before taking action</div>
</div></body></html>
"@
    $html | Out-File -Encoding utf8 -FilePath $reportPath
    Write-Log "HTML report: $reportPath" -Color Green
}

Write-Host @"

  ███████╗███████╗ ██████╗██████╗ ███████╗████████╗
  ██╔════╝██╔════╝██╔════╝██╔══██╗██╔════╝╚══██╔══╝
  ███████╗█████╗  ██║     ██████╔╝█████╗     ██║
  ╚════██║██╔══╝  ██║     ██╔══██╗██╔══╝     ██║
  ███████║███████╗╚██████╗██║  ██║███████╗   ██║
  ╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚══════╝   ╚═╝
  Sensitive Information / Secret Scanner
"@ -ForegroundColor Red

Write-Log "Scanning: $Path" -Color Cyan
Write-Log ""

$targetPath = if (Test-Path $Path) { (Resolve-Path $Path).Path } else { $Path }

$files = Get-ChildItem -Path $targetPath -File -Recurse:$Recurse -ErrorAction SilentlyContinue | Where-Object {
    $shouldExclude = $false
    $dir = $_.DirectoryName
    foreach ($ex in $excludeDirs) {
        if ($dir -match "\\$ex(\\|$)") { $shouldExclude = $true; break }
    }
    if (-not $shouldExclude) {
        foreach ($ex in $excludeExts) {
            if ($_.Extension -eq $ex) { $shouldExclude = $true; break }
        }
    }
    -not $shouldExclude
} | Select-Object -First 10000

foreach ($file in $files) {
    $filesScanned++
    if ($filesScanned % 100 -eq 0) { Write-Log "  Scanned $filesScanned files..." -Color DarkGray }

    try {
        $content = Get-Content -Path $file.FullName -Raw -ErrorAction Stop
    } catch { continue }

    foreach ($pattern in $patterns) {
        $matches = [regex]::Matches($content, $pattern.Regex)
        foreach ($m in $matches) {
            $secretsFound++
            $lineNum = ($content.Substring(0, $m.Index) -split "`n").Count
            $lineContent = ($content -split "`n")[$lineNum - 1]
            $start = [Math]::Max(0, $m.Index - 20)
            $context = $content.Substring($start, [Math]::Min($m.Length + 40, $content.Length - $start))

            $results += [PSCustomObject]@{
                PatternName = $pattern.Name
                FilePath = $file.FullName
                LineNumber = $lineNum
                Line = $lineContent.Trim()
                Match = $m.Value
            }

            if (-not $Quiet) {
                $relPath = $file.FullName.Replace($targetPath, "").TrimStart("\")
                Write-Host ("  [{0}] {1}:{2}" -f $pattern.Name, $relPath, $lineNum) -ForegroundColor Yellow
            }
        }
    }
}

Write-Log ""
Write-Log "Scan complete!" -Color Green
Write-Log "  Files scanned : $filesScanned" -Color Cyan
Write-Log "  Secrets found : $secretsFound" -Color $(if ($secretsFound -gt 0) { "Red" } else { "Green" })

if ($HTML) {
    if (-not (Test-Path $ReportDir)) { New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null }
    New-HtmlReport -Findings $results
}

$results | Format-Table PatternName, FilePath, LineNumber -AutoSize | Out-String | ForEach-Object { Write-Host $_ -ForegroundColor Gray }

return $results
