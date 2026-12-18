throw 'Broad proposal rejected by automatic review; not executable. The narrower cleanup_confirmed_qemu.ps1 recorded the authorized QEMU-evidenced cleanup.'
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$out=Join-Path $PSScriptRoot 'complete-2026-12-03'
$plan=Get-Content -LiteralPath (Join-Path $out 'qemu-cleanup-plan.json') -Raw | ConvertFrom-Json
$resultFile=Join-Path $out 'qemu-cleanup-result.json'
if (Test-Path -LiteralPath $resultFile) { throw 'Preserve existing QEMU cleanup result' }
$live=Get-CimInstance -Query "SELECT ProcessId,Name,CommandLine FROM Win32_Process WHERE Name='qemu-system-i386.exe' OR Name='qemu-system-x86_64.exe'"
foreach ($p in $live) { if ($p.CommandLine -and $p.CommandLine.ToLowerInvariant().Contains($root.ToLowerInvariant())) { throw "NT4 QEMU process still running: $($p.ProcessId)" } }
foreach ($row in $plan.files) {
 $target=[IO.Path]::GetFullPath($row.path)
 if (-not $target.StartsWith($root+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) { throw "Outside NT4: $target" }
 $item=Get-Item -LiteralPath $target
 if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne $row.bytes) { throw "Unexpected target: $target" }
 if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant() -ne $row.sha256) { throw "Changed file: $target" }
}
$removed=@()
foreach ($row in $plan.files) {
 $handle=[IO.File]::Open($row.path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None);$handle.Dispose()
 Remove-Item -LiteralPath $row.path -Force
 $removed+=$row
}
foreach ($folder in $plan.VM_folders) {
 $target=[IO.Path]::GetFullPath($folder)
 $vmRoot=[IO.Path]::GetFullPath((Join-Path $root 'vm'))
 if (-not $target.StartsWith($vmRoot+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) { throw 'VM directory outside NT4' }
 # All leaf files were individually checked above. Remove only empty directories,
 # deepest first, without recursive deletion or crossing shells.
 $emptyCandidates=@(Get-ChildItem -LiteralPath $target -Directory -Recurse | Sort-Object { $_.FullName.Length } -Descending)
 foreach ($entry in $emptyCandidates) { if (-not (Get-ChildItem -LiteralPath $entry.FullName -Force | Select-Object -First 1)) { Remove-Item -LiteralPath $entry.FullName -Force } }
 if (-not (Get-ChildItem -LiteralPath $target -Force | Select-Object -First 1)) { Remove-Item -LiteralPath $target -Force }
}
foreach ($row in $plan.protected) { if ((Get-FileHash -LiteralPath $row.path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $row.sha256) { throw "Protected NT4 artifact changed: $($row.path)" } }
$result=@{passed=$true;removed=$removed;removed_bytes=$plan.total_bytes;removed_VM_folders=$plan.VM_folders;protected=$plan.protected;shared_QEMU_installation_untouched=$true;other_projects_untouched=$true;historical_JSON_reports_and_source_scripts_retained=$true}
$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $resultFile -Encoding utf8
Write-Output "Removed $($removed.Count) NT4 QEMU runtime files, $($plan.total_bytes) bytes; shared emulator untouched."
