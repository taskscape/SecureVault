#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Path,
    [switch] $Rotate
)

$ErrorActionPreference = 'Stop'
if (-not [IO.Path]::IsPathFullyQualified($Path)) { throw 'Use an absolute path outside the application directory.' }
$keyRingPath = [IO.Path]::GetFullPath($Path)
$applicationRoot = [IO.Path]::GetFullPath((Split-Path $PSScriptRoot -Parent))
$relativePath = [IO.Path]::GetRelativePath($applicationRoot, $keyRingPath)
if (-not [IO.Path]::IsPathRooted($relativePath) -and $relativePath -ne '..' -and
    -not $relativePath.StartsWith('..' + [IO.Path]::DirectorySeparatorChar)) {
    throw 'The key ring must be outside the application directory.'
}
$keyDirectory = Split-Path $keyRingPath -Parent
if (-not (Test-Path -LiteralPath $keyDirectory -PathType Container)) {
    throw 'Create a dedicated key directory with access restricted to its administrator and the application identity before running this script.'
}

if ($Rotate) {
    $ring = Get-Content -LiteralPath $keyRingPath -Raw | ConvertFrom-Json -AsHashtable
    if (-not $ring.Keys -or -not $ring.Keys.ContainsKey($ring.ActiveKeyId)) { throw 'Invalid existing key ring.' }
} else {
    if (Test-Path -LiteralPath $keyRingPath) { throw 'Key ring already exists. Use -Rotate to retain existing keys and add a new active key.' }
    $ring = @{ ActiveKeyId = ''; Keys = @{} }
}
$keyId = [Guid]::NewGuid().ToString('N')
$ring.Keys[$keyId] = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$ring.ActiveKeyId = $keyId
$temporaryPath = $keyRingPath + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
try {
    $bytes = [Text.Encoding]::UTF8.GetBytes(($ring | ConvertTo-Json -Depth 5))
    $stream = [IO.File]::Open($temporaryPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $stream.Write($bytes)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    if ($Rotate) { [IO.File]::Replace($temporaryPath, $keyRingPath, [NullString]::Value) }
    else { [IO.File]::Move($temporaryPath, $keyRingPath) }
} finally {
    if (Test-Path -LiteralPath $temporaryPath) { Remove-Item -LiteralPath $temporaryPath }
}
Write-Output "Key ring saved to $keyRingPath. Active key ID: $keyId. Keep this file separate from vault backups."
