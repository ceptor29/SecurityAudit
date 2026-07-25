param(
    [ValidateSet("Audit","SecretScan","Baseline","All")]
    [string]$Mode = "Audit",

    [switch]$HTML,
    [switch]$CSV,
    [switch]$Quiet,

    [string]$ScanPath = ".",
    [string]$ReportDir = "$PSScriptRoot\Reports"
)

$toolsPath = $PSScriptRoot

switch ($Mode) {
    "Audit" {
        & "$toolsPath\SecurityAudit.ps1" -HTML:$HTML -CSV:$CSV -Quiet:$Quiet -ReportPath $ReportDir
    }
    "SecretScan" {
        & "$toolsPath\SecretScanner.ps1" -Path $ScanPath -HTML:$HTML -Quiet:$Quiet -ReportDir $ReportDir
    }
    "Baseline" {
        if (Test-Path "$toolsPath\SecurityAudit.ps1") {
            $baselinePath = "$toolsPath\baseline.json"
            Write-Host "Creating file integrity baseline..." -ForegroundColor Cyan
            & "$toolsPath\SecurityAudit.ps1" -Quiet:$Quiet
            if (Test-Path $baselinePath) {
                Write-Host "Baseline saved to: $baselinePath" -ForegroundColor Green
            } else {
                Write-Host "Baseline not created automatically. Use: .\$toolsPath\SecurityAudit.ps1" -ForegroundColor Yellow
            }
        }
    }
    "All" {
        Write-Host "`n========== SECURITY AUDIT ==========" -ForegroundColor Cyan
        & "$toolsPath\SecurityAudit.ps1" -HTML:$HTML -CSV:$CSV -Quiet:$Quiet -ReportPath $ReportDir
        Write-Host "`n========== SECRET SCAN ==========" -ForegroundColor Cyan
        & "$toolsPath\SecretScanner.ps1" -Path $ScanPath -HTML:$HTML -Quiet:$Quiet -ReportDir $ReportDir
    }
}
