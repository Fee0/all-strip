# Strips real Windows binaries with each preset and checks they behave like unstripped copies:
# system tools, Git, and the Rust toolchain (rustc.exe and rustc_driver.dll), which then has to
# compile and run a program.
# Usage (from the repository root):  powershell -File tests\windows\real-binaries.ps1
# Native tools write to stderr; Windows PowerShell would turn that into terminating errors.
$ErrorActionPreference = 'Continue'
cargo build -q --release -p all-strip-cli
$U = (Resolve-Path 'target\release\all-strip.exe').Path
$W = Join-Path $env:TEMP "all-strip-real-$PID"
New-Item -ItemType Directory -Force $W | Out-Null
$sample = Join-Path $W 'sample.txt'
Set-Content -Path $sample -Value "alpha`nroot beta`ngamma root"
$fail = 0; $checked = 0

$cases = @(
    @{ Name = 'where.exe';    Bin = "$env:SystemRoot\System32\where.exe";    Args = @('cmd') },
    @{ Name = 'findstr.exe';  Bin = "$env:SystemRoot\System32\findstr.exe";  Args = @('/n', 'root', $sample) },
    @{ Name = 'certutil.exe'; Bin = "$env:SystemRoot\System32\certutil.exe"; Args = @('-hashfile', $sample, 'SHA256') },
    @{ Name = 'sort.exe';     Bin = "$env:SystemRoot\System32\sort.exe";     Args = @($sample) },
    # Git's own git.exe (cmd\git.exe is a launcher that only works in place) with its DLLs,
    # which are stripped as well.
    @{ Name = 'git.exe';      Bin = "$env:ProgramFiles\Git\mingw64\bin\git.exe"; Args = @('hash-object', $sample); Libs = "$env:ProgramFiles\Git\mingw64\bin" },
    @{ Name = 'cargo.exe';    Bin = (Join-Path (rustc --print sysroot) 'bin\cargo.exe'); Args = @('--version') }
)

function Invoke-Case($exe, $arguments) {
    $out = & $exe @arguments 2>&1 | Out-String
    "$out exit $LASTEXITCODE"
}

foreach ($c in $cases) {
    if (-not $c.Bin -or -not (Test-Path $c.Bin)) { "skip $($c.Name)"; continue }
    $orig = Join-Path $W "orig"; New-Item -ItemType Directory -Force $orig | Out-Null
    Copy-Item $c.Bin (Join-Path $orig $c.Name)
    if ($c.Libs) { Copy-Item (Join-Path $c.Libs '*.dll') $orig }
    $want = (Invoke-Case (Join-Path $orig $c.Name) $c.Args).Replace($orig, 'X')
    # A case that fails unstripped would compare two identical errors.
    if (-not $want.EndsWith(' exit 0')) { $fail = 1; "$($c.Name): the unstripped copy fails: $want"; continue }
    foreach ($preset in 'default', 'max') {
        $d = Join-Path $W $preset; New-Item -ItemType Directory -Force $d | Out-Null
        $exe = Join-Path $d $c.Name
        Copy-Item $c.Bin $exe -Force
        $targets = @($exe)
        if ($c.Libs) {
            Copy-Item (Join-Path $c.Libs '*.dll') $d -Force
            $targets += Get-ChildItem (Join-Path $d '*.dll') | ForEach-Object FullName
        }
        & $U -q --preset $preset @targets
        if ($LASTEXITCODE -ne 0) { $fail = 1; "$($c.Name) $preset`: all-strip failed"; continue }
        $have = (Invoke-Case $exe $c.Args).Replace($d, 'X')
        if ($have -eq $want) {
            $checked++
            "{0,-13} {1,-8} ok  {2,9} -> {3,9} bytes" -f $c.Name, $preset, (Get-Item $c.Bin).Length, (Get-Item $exe).Length
        } else {
            $fail = 1; "$($c.Name) $preset`: output differs"; "--- want`n$want`n--- have`n$have"
        }
    }
}

# The Rust toolchain: strip rustc.exe and rustc_driver.dll, then build and run a program.
$tc = rustc --print sysroot
Set-Content -Path (Join-Path $W 'hello.rs') -Value 'fn main() { let v: Vec<u64> = (1..=10).collect(); println!("{}", v.iter().sum::<u64>()); std::process::exit(3) }'
$want = $null
foreach ($preset in 'orig', 'default', 'max') {
    $t = Join-Path $W "tc-$preset"
    Copy-Item $tc $t -Recurse
    if ($preset -ne 'orig') {
        $targets = @(Join-Path $t 'bin\rustc.exe') + @(Get-ChildItem (Join-Path $t 'bin') -Filter 'rustc_driver-*.dll' | ForEach-Object FullName)
        & $U -q --preset $preset @targets
        if ($LASTEXITCODE -ne 0) { $fail = 1; "rustc $preset`: all-strip failed"; continue }
    }
    $hello = Join-Path $W "hello-$preset.exe"
    & (Join-Path $t 'bin\rustc.exe') -O -o $hello (Join-Path $W 'hello.rs')
    $got = "$(& $hello) exit $LASTEXITCODE / $(& (Join-Path $t 'bin\rustc.exe') --version)"
    "rustc  {0,-8} {1}" -f $preset, $got
    if ($preset -eq 'orig') { $want = $got } elseif ($got -ne $want) { $fail = 1; "rustc $preset differs" } else { $checked++ }
}
Remove-Item -Recurse -Force $W
"real binaries: $checked stripped variants behaved like the originals"
exit $fail
