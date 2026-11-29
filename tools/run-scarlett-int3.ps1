$ErrorActionPreference = "Stop"
$Root = "C:\XSE\XSE"
$BuildDir = "C:\XSE\xse-build"
$Game = "C:\GTA Poddelka\game_scarlett_master.exe"
$env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH
if (-not (Test-Path $Root)) { throw "XSE repository not found: $Root" }
if (-not (Test-Path $Game)) { throw "Game executable not found: $Game" }

$NL = [Environment]::NewLine
$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$LogDir = Join-Path ([Environment]::GetFolderPath("Desktop")) "XSE_RUN_$Stamp"
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
$Report = Join-Path $LogDir "XSE_RUN_REPORT.txt"

function Invoke-Captured {
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$FilePath,
        [Parameter(Mandatory=$true)][string]$ArgumentLine,
        [Parameter(Mandatory=$true)][string]$WorkingDirectory,
        [int]$TimeoutSeconds = 900
    )
    $stdout = Join-Path $LogDir ($Name + ".stdout.txt")
    $stderr = Join-Path $LogDir ($Name + ".stderr.txt")
    Add-Content -Path $Report -Value ($NL + "========== $Name ==========")
    $p = Start-Process -FilePath $FilePath -ArgumentList $ArgumentLine -WorkingDirectory $WorkingDirectory -PassThru -NoNewWindow -Wait:$false -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
        try { $p.Kill() } catch {}
        Add-Content -Path $Report -Value "TIMEOUT after $TimeoutSeconds seconds"
        throw "$Name timed out. Logs: $LogDir"
    }
    $p.Refresh()
    $code = [int]$p.ExitCode
    Add-Content -Path $Report -Value "Exit code: $code"
    if (Test-Path $stdout) {
        Add-Content -Path $Report -Value ($NL + "--- STDOUT ---")
        Get-Content $stdout | Add-Content -Path $Report
    }
    if (Test-Path $stderr) {
        Add-Content -Path $Report -Value ($NL + "--- STDERR ---")
        Get-Content $stderr | Add-Content -Path $Report
    }
    Write-Host ("{0}: exit {1}" -f $Name, $code)
    return $code
}

try {
    $git = Invoke-Captured -Name "GIT_PULL" -FilePath "git.exe" -ArgumentLine "pull --ff-only origin main" -WorkingDirectory $Root -TimeoutSeconds 180
    if ($git -ne 0) { throw "Git pull failed. See $Report" }

    $buildExit = Invoke-Captured -Name "BUILD" -FilePath "cmake.exe" -ArgumentLine ('--build "' + $BuildDir + '" --parallel 8') -WorkingDirectory $Root -TimeoutSeconds 900
    if ($buildExit -ne 0) { throw "Build failed. See $Report" }

    $tests = Invoke-Captured -Name "CTEST" -FilePath "ctest.exe" -ArgumentLine ('--test-dir "' + $BuildDir + '" --output-on-failure') -WorkingDirectory $Root -TimeoutSeconds 300
    if ($tests -ne 0) { throw "Tests failed. See $Report" }

    $exe = Join-Path $BuildDir "XSE.exe"
    if (-not (Test-Path $exe)) { throw "Built XSE.exe not found: $exe" }
    $run = Invoke-Captured -Name "GAME_TRACE_INT3_CONTINUE" -FilePath $exe -ArgumentLine ('--trace-pe-int3 "' + $Game + '" 200000000') -WorkingDirectory $Root -TimeoutSeconds 1800

    Add-Content -Path $Report -Value ($NL + "========== SUMMARY ==========")
    Add-Content -Path $Report -Value "Build: PASS"
    Add-Content -Path $Report -Value "CTest: PASS"
    Add-Content -Path $Report -Value "Game run exit code: $run"
    Add-Content -Path $Report -Value "Full report: $Report"
    Write-Host ""
    Write-Host "BUILD: PASS"
    Write-Host "CTEST: PASS"
    Write-Host "GAME RUN EXIT: $run"
    Write-Host "REPORT: $Report"
    Write-Host ""
    Get-Content $Report -Tail 100
}
catch {
    Add-Content -Path $Report -Value ($NL + "FATAL: " + $_.Exception.Message)
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host "REPORT: $Report"
    if (Test-Path $Report) { Get-Content $Report -Tail 100 }
    exit 1
}
