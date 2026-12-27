# Research-only build, source lock, empty isolated directory. No install.
param(
    [Parameter(Mandatory=$true)][string] $BuildRoot,
    [string] $SourceArchive
)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw '64-bit PowerShell required' }
$BuildRoot = [IO.Path]::GetFullPath($BuildRoot)
if (Test-Path -LiteralPath $BuildRoot) {
    if ((Get-ChildItem -Force -LiteralPath $BuildRoot | Measure-Object).Count -ne 0) {
        throw 'BuildRoot must be empty; no existing files are replaced'
    }
} else {
    New-Item -ItemType Directory -Path $BuildRoot | Out-Null
}
$source = Join-Path $BuildRoot 'openssl-4.1.1'
$archive = Join-Path $BuildRoot 'openssl-4.1.1.tar.gz'
$dll = Join-Path $BuildRoot 'arl_openssl_lab.dll'
$bridge = Join-Path $PSScriptRoot 'ArlOpenSSLLab.c'
$expected = 'cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62'
if ($SourceArchive) {
    $SourceArchive = [IO.Path]::GetFullPath($SourceArchive)
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $SourceArchive).Hash.ToLowerInvariant() -ne $expected) {
        throw 'OpenSSL source hash mismatch'
    }
    Copy-Item -LiteralPath $SourceArchive -Destination $archive
} else {
    Invoke-WebRequest -Uri 'https://github.com/openssl/openssl/releases/download/openssl-4.1.1/openssl-4.1.1.tar.gz' -OutFile $archive
}
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant() -ne $expected) {
    throw 'OpenSSL source hash mismatch'
}
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vswhere = Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) { throw 'MSVC vswhere not present' }
    $vs = (& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath |
              Select-Object -First 1)
    if (-not $vs) { throw 'MSVC x64 not present' }
    Import-Module (Join-Path $vs 'Common7\Tools\Microsoft.VisualStudio.DevShell.dll')
    Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64'
}
foreach ($tool in @('cl.exe','nmake.exe','perl.exe','tar.exe','dumpbin.exe')) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "Required preinstalled tool missing: $tool" }
}
if ($env:VSCMD_ARG_TGT_ARCH -and $env:VSCMD_ARG_TGT_ARCH -ne 'x64') {
    throw 'MSVC target architecture is not x64'
}
& tar.exe -xzf $archive -C $BuildRoot
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $source -PathType Container)) { throw 'Source extraction failed' }
Push-Location $source
try {
    # OpenSSL official NOTES-WINDOWS.md VC-WIN64A static path, no assembler dependency.
    & perl.exe Configure VC-WIN64A no-shared no-asm no-tests no-docs no-comp no-makedepend
    if ($LASTEXITCODE -ne 0) { throw 'OpenSSL Configure failed' }
    & nmake.exe build_libs
    if ($LASTEXITCODE -ne 0) { throw 'OpenSSL library build failed' }
    $crypto = Join-Path $source 'libcrypto.lib'
    if (-not (Test-Path -LiteralPath $crypto -PathType Leaf)) { throw 'Static libcrypto missing' }
} finally {
    Pop-Location
}
Push-Location $BuildRoot
try {
    # /Gd and x64 unified calling convention match Python ctypes.CDLL.
    # /MT statically links the MSVC C runtime, consistent with this OpenSSL profile.
    $include = '/I' + (Join-Path $source 'include')
    $obj = Join-Path $BuildRoot 'ArlOpenSSLLab.obj'
    # Compile exactly one C source. /TC is global to the compiler invocation;
    # never pass object/static import libraries as source inputs to it.
    $msvcCl = (Get-Command cl.exe -CommandType Application).Source
    $msvcLink = Join-Path (Split-Path -Parent $msvcCl) 'link.exe'
    if (-not (Test-Path -LiteralPath $msvcLink -PathType Leaf)) { throw 'MSVC sibling link.exe missing' }
    $clArgs = @('/nologo','/c','/TC','/std:c11','/Gd','/MT','/O2','/W4',$include,("/Fo" + $obj),$bridge)
    & $msvcCl @clArgs
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $obj -PathType Leaf)) { throw 'FFI C object build failed' }
    # Separate MSVC linker invocation: /MT is encoded in the object directives,
    # /DLL creates the library from the bridge object and pinned static libcrypto.
    $linkArgs = @('/NOLOGO','/DLL','/MACHINE:X64',"/OUT:$dll",'/DYNAMICBASE','/NXCOMPAT','/OPT:REF',
        $obj,$crypto,'ws2_32.lib','gdi32.lib','advapi32.lib','crypt32.lib','user32.lib','bcrypt.lib')
    & $msvcLink @linkArgs
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw 'FFI DLL link failed' }
    $hdr = (& dumpbin.exe /HEADERS $dll | Out-String)
    if ($LASTEXITCODE -ne 0 -or $hdr -notmatch '(?i)8664\s+machine\s+\(x64\)') { throw 'Unexpected DLL ABI' }
    $exports = (& dumpbin.exe /EXPORTS $dll | Out-String)
    if ($LASTEXITCODE -ne 0) { throw 'DLL exports could not be inspected' }
    $expectedExports = @('arl_lab_generate','arl_lab_protect','arl_lab_sign','arl_lab_unprotect','arl_lab_verify','arl_lab_version') | Sort-Object
    $actualExports = [regex]::Matches($exports,'(?m)^\s*\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(\w+)\s*$') |
        ForEach-Object { $_.Groups[1].Value } | Sort-Object
    if (($expectedExports -join ',') -cne ($actualExports -join ',')) {
        throw 'Unexpected FFI export surface'
    }
    $dependencies = (& dumpbin.exe /DEPENDENTS $dll | Out-String)
    if ($LASTEXITCODE -ne 0) { throw 'DLL dependencies could not be inspected' }
    $depNames = [regex]::Matches($dependencies,'(?im)^\s+([A-Z0-9_-]+\.dll)\s*$') |
        ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() }
    if (@($depNames).Count -eq 0) { throw 'Unable to establish dependency inventory' }
    foreach ($name in $depNames) {
        if ($name -notmatch '^(kernel32|kernelbase|ntdll|advapi32|crypt32|ws2_32|gdi32|user32|bcrypt|bcryptprimitives|rpcrt4|secur32|msvcrt|ucrtbase)\.dll$' -and $name -notmatch '^api-ms-win-[a-z0-9-]+\.dll$') {
            throw "Unexpected non-system dependency: $name"
        }
    }
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dll).Hash.ToLowerInvariant()
    Write-Output "SOURCE_SHA256=$expected"
    Write-Output "ARL_G3_BACKEND=native"
    Write-Output "ARL_G3_NATIVE=$dll"
    Write-Output "ARL_G3_NATIVE_SHA256=$hash"
    Write-Output "SYSTEM_DLLS=$($depNames -join ',')"
    # CI can use this explicit lock in subsequent same-job tests. Do not upload DLL.
    if ($env:GITHUB_ENV) {
        @("ARL_G3_BACKEND=native","ARL_G3_NATIVE=$dll","ARL_G3_NATIVE_SHA256=$hash") |
            Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
    }
} finally {
    Pop-Location
}
