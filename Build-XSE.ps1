[CmdletBinding()]
param(
    [string]$BuildDirectory = (Join-Path (Split-Path $PSScriptRoot) 'xse-build'),
    [string]$Toolchain = 'C:\msys64\ucrt64',
    [string]$CMake = 'C:\Program Files\CMake\bin\cmake.exe',
    [ValidateRange(1, 64)][int]$Jobs = 8
)

$ErrorActionPreference = 'Stop'
$BuildDirectory = [System.IO.Path]::GetFullPath($BuildDirectory)
$bin = Join-Path $Toolchain 'bin'
$ctest = Join-Path (Split-Path $CMake) 'ctest.exe'
$tempDirectory = Join-Path $BuildDirectory 'temp'
New-Item -ItemType Directory -Path $tempDirectory -Force | Out-Null

$oldPath = $env:Path
$oldTemp = $env:TEMP
$oldTmp = $env:TMP

try {
    $env:Path = "$bin;$oldPath"
    $env:TEMP = $tempDirectory
    $env:TMP = $tempDirectory

    & $CMake -S $PSScriptRoot -B $BuildDirectory -G Ninja `
        "-DCMAKE_MAKE_PROGRAM=$bin/ninja.exe" `
        "-DCMAKE_C_COMPILER=$bin/gcc.exe" `
        "-DCMAKE_CXX_COMPILER=$bin/g++.exe" `
        "-DUNICORN_INCLUDE_DIR=$Toolchain/include" `
        "-DUNICORN_LIBRARY=$Toolchain/lib/libunicorn.dll.a" `
        -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
    if ($LASTEXITCODE -ne 0) { throw 'XSE configuration failed.' }

    & $CMake --build $BuildDirectory --parallel $Jobs
    if ($LASTEXITCODE -ne 0) { throw 'XSE build failed.' }

    & $ctest --test-dir $BuildDirectory --output-on-failure
    if ($LASTEXITCODE -ne 0) { throw 'XSE tests failed.' }

    Write-Host "Built XSE and passed tests in $BuildDirectory"
} finally {
    $env:Path = $oldPath
    $env:TEMP = $oldTemp
    $env:TMP = $oldTmp
}
