$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$scope = (Resolve-Path -LiteralPath (Join-Path $workspace 'superopt-v41/windows')).Path
$prefix = $scope.TrimEnd('\') + '\'
$protected = @{}
$manifest = Get-Content -Raw -LiteralPath (Join-Path $workspace 'superopt-v40/preservation.json') | ConvertFrom-Json
foreach ($record in $manifest.checks) { $protected[[IO.Path]::GetFullPath($record.path).ToLowerInvariant()] = $true }
$latest = Join-Path $workspace 'superopt-v41/compact-runtime/windows/am386-dx40-performance-v41-Bcompact/vm'
foreach ($name in @('disk-cas-lab.img','ntfs-secondary.img','boot-cd-classic.img')) {
    if (-not (Test-Path -LiteralPath (Join-Path $latest $name))) { throw "Latest media missing: $name" }
}
$active = @(Get-CimInstance Win32_Process -Filter "Name = '86Box.exe'")
foreach ($process in $active) {
    if (-not $process.CommandLine) { throw 'Unreadable emulator command line; refuse deletion.' }
    if ($process.CommandLine.IndexOf($scope,[StringComparison]::OrdinalIgnoreCase) -ge 0) { throw 'An emulator is still using the cleanup scope.' }
}
$files = @()
foreach ($file in Get-ChildItem -LiteralPath $scope -Recurse -File -Filter '*.img') {
    $target = (Resolve-Path -LiteralPath $file.FullName).Path
    if (-not $target.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) { throw 'Outside cleanup scope.' }
    if ($protected.ContainsKey($target.ToLowerInvariant())) { continue }
    if ($file.Name -notin @('disk-cas-lab.img','ntfs-secondary.img','boot-cd-classic.img')) { continue }
    if ($file.Directory.Name -ne 'vm') { continue }
    $ancestor = $file
    while ($ancestor.FullName -ne $workspace) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point: $($ancestor.FullName)" }
        $ancestor = Get-Item -LiteralPath (Split-Path -Parent $ancestor.FullName)
    }
    $files += [pscustomobject]@{path=$target; bytes=$file.Length; sha256=$null; deleted=$false}
}
$output = Join-Path $workspace 'superopt-v41/media-cleanup-r2.json'
if (Test-Path -LiteralPath $output) { throw 'Do not overwrite historical cleanup records.' }
$report = [pscustomobject]@{scope=$scope; latest_retained=$latest; protected_count=$manifest.checks.Count; free_before=(Get-PSDrive C).Free; free_after=$null; files=$files}
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $output -Encoding utf8
foreach ($record in $files) {
    $target = (Resolve-Path -LiteralPath $record.path).Path
    if (-not $target.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or $protected.ContainsKey($target.ToLowerInvariant())) { throw 'Target changed or protected.' }
    $record.sha256 = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
    $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $output -Encoding utf8
    Remove-Item -LiteralPath $target
    $record.deleted = -not (Test-Path -LiteralPath $target)
    $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $output -Encoding utf8
}
$report.free_after = (Get-PSDrive C).Free
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $output -Encoding utf8
[pscustomobject]@{deleted=@($files | Where-Object deleted).Count; logical_bytes=($files | Measure-Object bytes -Sum).Sum; retained=$latest} | ConvertTo-Json
