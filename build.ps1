# Builds OpenAM-VirusA on Windows (VST3, CLAP, Standalone .exe) and runs CTest.
# Uses Visual Studio's ClangCL toolset by default to match Windows CI; pass -Toolset "" for MSVC cl.exe.
param(
    [string]$BuildDir = "build",
    [string]$Config = "Release",
    [string]$JuceDir = "",
    [string]$ClapDir = "",
    [string]$Toolset = "ClangCL"
)

$ErrorActionPreference = "Stop"

$cmakeArgs = @("-S", ".", "-B", $BuildDir, "-DCMAKE_BUILD_TYPE=$Config")
if ($Toolset -ne "") { $cmakeArgs += @("-T", $Toolset) }
if ($JuceDir -ne "") { $cmakeArgs += "-DOPENAMVIRUSA_JUCE_DIR=$JuceDir" }
if ($ClapDir -ne "") { $cmakeArgs += "-DOPENAM_CLAP_DIR=$ClapDir" }

& cmake @cmakeArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& cmake --build $BuildDir --config $Config --parallel 4
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& ctest --test-dir $BuildDir -C $Config --output-on-failure
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$version = (Get-Content VERSION -Raw).Trim()
$art = Join-Path $BuildDir "OpenAMVirusA_artefacts\$Config"
$out = "OpenAM-VirusA-v$version-Windows"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item -Recurse -Force "$art\VST3\OpenAM-VirusA.vst3" "$out\"
if (Test-Path "$art\CLAP\OpenAM-VirusA.clap") {
    Copy-Item -Recurse -Force "$art\CLAP\OpenAM-VirusA.clap" "$out\"
}
Copy-Item -Force "$art\Standalone\OpenAM-VirusA.exe" "$out\"
Copy-Item -Force README.md, LICENSE "$out\"
Copy-Item -Force roms\README.md "$out\ROM-LICENSE.md"
Copy-Item -Force fonts\OFL-*.txt "$out\"
Compress-Archive -Path "$out\*" -DestinationPath "$out.zip" -Force
Write-Host "Packaged $out.zip"
