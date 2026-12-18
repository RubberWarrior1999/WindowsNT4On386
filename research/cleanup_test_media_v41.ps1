$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$prefix = $workspace.TrimEnd('\') + '\'
$protected = @{}
$manifest = Get-Content -Raw -LiteralPath (Join-Path $workspace 'superopt-v40/preservation.json') | ConvertFrom-Json
foreach ($record in $manifest.checks) { $protected[[IO.Path]::GetFullPath($record.path).ToLowerInvariant()] = $true }
$keepFolders = @('vm\original-386\','vm\arith-v23-maxperf30-r2-386\','superopt-v35\workload-runtime\vm\','superopt-v41\')
$candidates = @()
foreach ($file in Get-ChildItem -LiteralPath $workspace -Recurse -File -Filter '*.img') {
    $resolved = (Resolve-Path -LiteralPath $file.FullName).Path
    if (-not $resolved.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) { throw "Outside workspace: $resolved" }
    $relative = $resolved.Substring($prefix.Length)
    if ($protected.ContainsKey($resolved.ToLowerInvariant())) { continue }
    if (@($keepFolders | Where-Object { $relative.StartsWith($_,[StringComparison]::OrdinalIgnoreCase) }).Count) { continue }
    if ($file.Name -notin @('disk-cas-lab.img','ntfs-secondary.img','boot-cd-classic.img')) { continue }
    if ($relative -notmatch '^(vm\\|superopt-v(32|34|36|37|38|40)\\.*\\vm\\)') { continue }
    $ancestor = $file
    while ($ancestor.FullName -ne $workspace) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point blocks deletion: $($ancestor.FullName)" }
        $ancestor = Get-Item -LiteralPath (Split-Path -Parent $ancestor.FullName)
    }
    $candidates += [pscustomobject]@{path=$resolved; relative=$relative; bytes=$file.Length; sha256=$null; deleted=$false}
}
$output = Join-Path $workspace 'superopt-v41/media-cleanup.json'
if (Test-Path -LiteralPath $output) { throw 'Preserve prior cleanup records; do not overwrite.' }
$freeBefore = (Get-PSDrive C).Free
$report = [pscustomobject]@{scope='Old NT4 experimental VM media only'; protected_54_preserved=$true; current_v41_preserved=$true; latest_NT4_ISO_preserved=$true; other_projects_untouched=$true; free_before=$freeBefore; free_after=$null; files=$candidates}
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $output -Encoding utf8
foreach ($record in $candidates) {
    # Revalidate the exact target immediately before deleting this single file.
    $target = (Resolve-Path -LiteralPath $record.path).Path
    if (-not $target.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or $protected.ContainsKey($target.ToLowerInvariant())) { throw 'Deletion target changed or protected' }
    $record.sha256 = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
    $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $output -Encoding utf8
    Remove-Item -LiteralPath $target
    $record.deleted = -not (Test-Path -LiteralPath $target)
}
$report.free_after = (Get-PSDrive C).Free
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $output -Encoding utf8
$logical = ($candidates | Measure-Object bytes -Sum).Sum
Write-Output "Deleted $($candidates.Count) old test files; logical bytes $logical; free bytes gained $($report.free_after-$freeBefore). Current media and 54 protected artifacts retained."
