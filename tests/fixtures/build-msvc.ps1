# Builds the MSVC fixtures (Rich header, CodeView/POGO/VC_FEATURE debug entries, real timestamps).
# Requires Visual Studio with the C++ x64 tools. Run from the repository root:
#   powershell -File tests/fixtures/build-msvc.ps1
# The PDB path written into the binaries is replaced with a fake one (/PDBALTPATH) so the
# fixtures do not carry the builder's real paths. The script fails if the builder's user name
# appears anywhere in the output.
$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot"
$src = Join-Path $root 'src'
$out = Join-Path $root 'bin\pe'
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'Visual Studio C++ tools not found' }
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'

$work = Join-Path ([IO.Path]::GetTempPath()) "all-strip-msvc-$PID"
New-Item -ItemType Directory -Force $work | Out-Null
Copy-Item "$src\hello.c", "$src\lib.c", "$src\exc.cpp", "$src\cdata.c" $work
New-Item -ItemType Directory -Force $out | Out-Null

$cmds = @(
    'cl /nologo /O1 /Zi /LD lib.c /Fe:msvc-fix.dll /link /DEBUG /PDBALTPATH:C:\Users\alice\work\msvc-fix.pdb',
    'cl /nologo /O1 /Zi hello.c msvc-fix.lib /Fe:msvc-hello.exe /link /DEBUG /PDBALTPATH:C:\Users\alice\work\msvc-hello.pdb',
    'cl /nologo /O1 /Zi /EHsc /GR exc.cpp /Fe:msvc-exc.exe /link /DEBUG /PDBALTPATH:C:\Users\alice\work\msvc-exc.pdb',
    'cl /nologo /O1 /Zi cdata.c /Fe:msvc-data.exe /link /DEBUG /PDBALTPATH:C:\Users\alice\work\msvc-data.pdb'
) -join ' && '
cmd /c "`"$vcvars`" >nul && cd /d `"$work`" && $cmds"
if ($LASTEXITCODE -ne 0) { throw "MSVC build failed ($LASTEXITCODE)" }

foreach ($f in 'msvc-fix.dll', 'msvc-hello.exe', 'msvc-exc.exe', 'msvc-data.exe') {
    $bytes = [IO.File]::ReadAllBytes((Join-Path $work $f))
    # UTF-8 (a non-ASCII name in a PDB path) and UTF-16 at either alignment.
    $text = [Text.Encoding]::UTF8.GetString($bytes) + [Text.Encoding]::Unicode.GetString($bytes) +
        [Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1)
    if ($text.IndexOf($env:USERNAME, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "$f contains the builder's user name; refusing to write it as a fixture (the build stays in $work)"
    }
    Copy-Item (Join-Path $work $f) $out
}
Remove-Item -Recurse -Force $work
Get-ChildItem "$out\msvc-*" | Format-Table Name, Length
