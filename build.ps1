# Builds the portable ZIP and the installer into .\dist.
# Needs internet access the first time (NuGet packages). The results need none.
param([string]$Version = '1.1.0', [switch]$SkipTests)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$dotnet = Join-Path $root '.tools\dotnet\dotnet.exe'
if (-not (Test-Path $dotnet)) { $dotnet = 'dotnet' }
function Invoke-Checked([scriptblock]$Command) { & $Command; if ($LASTEXITCODE -ne 0) { throw "Command failed: $Command" } }

if (-not $SkipTests) { Invoke-Checked { & $dotnet test "$root\tests\IISLogFinder.Tests" -c Release --nologo } }

$dist = Join-Path $root 'dist'
$app = Join-Path $dist 'app'
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
# ReadyToRun compiles ahead of time, so the app starts faster.
Invoke-Checked { & $dotnet publish "$root\src\IISLogFinder.App" -c Release -r win-x64 --self-contained true -p:Version=$Version -p:PublishReadyToRun=true -o $app --nologo -v q }
Copy-Item "$root\README.md" $app
Copy-Item "$root\THIRD-PARTY-NOTICES.txt" $app

# The installer and the ZIP do not depend on each other, so they are compressed at the same time.
$iscc = Get-ChildItem "$root\.tools\innosetup" -Recurse -Filter ISCC.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
if (-not $iscc) { $iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" }
$setup = $null
if (Test-Path $iscc) {
    $setup = Start-Process $iscc -ArgumentList '/Q', "/DAppVersion=$Version", "`"$root\installer\setup.iss`"" -PassThru -NoNewWindow
    $null = $setup.Handle  # keeps ExitCode available
}
else { Write-Warning 'Inno Setup was not found, so only the portable ZIP is built.' }

# The portable copy is the same program plus a marker that keeps its data next to it.
$portable = Join-Path $dist 'IISLogFinder'
Copy-Item $app $portable -Recurse
Set-Content "$portable\portable.txt" 'While this file exists, logs and settings are stored in the Data folder next to the program.' -Encoding ascii
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($portable, "$dist\IISLogFinder-$Version-portable.zip", 'Optimal', $true)
Remove-Item $portable -Recurse -Force

if ($setup) { $setup.WaitForExit(); if ($setup.ExitCode -ne 0) { throw 'Building the installer failed.' } }

$sums = Get-ChildItem $dist -File | ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.Name)`n" }
[IO.File]::WriteAllText("$dist\SHA256SUMS.txt", -join $sums)
Get-ChildItem $dist -File | Select-Object Name, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }
