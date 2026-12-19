# Builds the .NET fixtures. Requires the .NET 8 SDK. Run from the repository root:
#   powershell -File tests/fixtures/build-dotnet.ps1
# - pe/dotnet-hello.dll: the managed program as `dotnet build` writes it (IL only, a CLR
#   header, a CodeView entry naming its portable PDB).
# - pe/dotnet-single.exe: the same program published as one file: the native apphost with the
#   program bundled after its image, and the PDB embedded in the program's debug directory.
# Source paths are mapped (PathMap) to C:\Users\alice\work\dotnet, as if alice had built them.
# The script fails if the builder's user name appears anywhere in the output.
$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot"
$out = Join-Path $root 'bin\pe'
$work = Join-Path ([IO.Path]::GetTempPath()) "all-strip-dotnet-$PID"
New-Item -ItemType Directory -Force $work | Out-Null
Copy-Item (Join-Path $root 'src\dotnet\*') $work
$alice = 'C:\Users\alice\work\dotnet'
$common = @('-c', 'Release', '-nologo', '-v', 'q', "-p:PathMap=$work=$alice",
    "-p:BaseIntermediateOutputPath=$work\obj\", '-p:GenerateDocumentationFile=false')

& dotnet build "$work\hello.csproj" @common -o "$work\build" -p:DebugType=portable
if ($LASTEXITCODE -ne 0) { throw "dotnet build failed ($LASTEXITCODE)" }
& dotnet publish "$work\hello.csproj" @common -o "$work\single" -r win-x64 --self-contained false `
    -p:PublishSingleFile=true -p:DebugType=embedded
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed ($LASTEXITCODE)" }

$files = @{
    'dotnet-hello.dll' = "$work\build\dotnet-hello.dll"
    'dotnet-single.exe' = "$work\single\dotnet-hello.exe"
}
foreach ($name in $files.Keys) {
    $bytes = [IO.File]::ReadAllBytes($files[$name])
    # UTF-8 (a non-ASCII name in a PDB path) and UTF-16 at either alignment.
    $text = [Text.Encoding]::UTF8.GetString($bytes) + [Text.Encoding]::Unicode.GetString($bytes) +
        [Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1)
    foreach ($leak in @($env:USERNAME, $work)) {
        if ($text.IndexOf($leak, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "$name contains '$leak'; refusing to write it as a fixture (the build stays in $work)"
        }
    }
    Copy-Item $files[$name] (Join-Path $out $name)
}
Remove-Item -Recurse -Force $work
Get-ChildItem "$out\dotnet-*" | Format-Table Name, Length
