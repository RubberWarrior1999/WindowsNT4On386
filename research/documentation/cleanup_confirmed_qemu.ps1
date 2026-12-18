# Narrow replacement for the rejected broad plan: no directory removal and no
# CPU-name heuristic. Every runtime file requires an explicit QEMU JSON record.
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$out=Join-Path $PSScriptRoot 'complete-2026-12-03'
$proposal=Get-Content -LiteralPath (Join-Path $out 'qemu-cleanup-plan.json') -Raw | ConvertFrom-Json
$targetDisk=Join-Path $root 'vm\arith-v23-maxperf30-r2-486\disk-cas-lab.img'
$resultFile=Join-Path $out 'qemu-cleanup-result.json'
if (Test-Path -LiteralPath $resultFile) { throw 'Preserve the existing result' }
$confirmed=@()
foreach ($row in $proposal.files) {
 $path=[IO.Path]::GetFullPath($row.path)
 if (-not $path.StartsWith($root+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) { throw 'Outside NT4' }
 $evidence=$null;$field=$null;$value=$null
 if ($path -eq $targetDisk) {
  $evidence=Join-Path $root 'reports\maxperf30-r2-486-run2\result.json';$field='engine'
  # unicode_guest_v25.py boot(kind,...) selects this exact arith-v23 VM for
  # kind=maxperf30-r2-486 and calls headless_boot_v14.qemu for suffix 486.
  $launcher=Get-Content -LiteralPath (Join-Path $root 'unicode_guest_v25.py') -Raw
  if (-not ($launcher.Contains("if kind.endswith('486'):") -and $launcher.Contains("vm=ROOT/'vm'/('arith-v23-'+kind)"))) { throw 'Clone-to-QEMU launch provenance changed' }
 } elseif ($path.StartsWith((Join-Path $root 'reports')+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
  $parent=[IO.Path]::GetDirectoryName($path)
  if ([IO.Path]::GetFileName($parent) -eq 'atomic-folds-study') {
   if ([IO.Path]::GetFileName($path) -in @('qemu-neg-data.bin','ring3-neg-test.img')) { $evidence=Join-Path $parent 'qemu-neg-result.json';$field='engine' }
  } elseif (Test-Path -LiteralPath (Join-Path $parent 'result.json')) { $evidence=Join-Path $parent 'result.json';$field='engine' }
  elseif (Test-Path -LiteralPath (Join-Path $parent 'control.json')) { $evidence=Join-Path $parent 'control.json';$field='mode' }
 }
 if (-not $evidence) { continue }
 $proof=Get-Content -LiteralPath $evidence -Raw | ConvertFrom-Json
 $value=[string]$proof.$field
 if (-not $value.StartsWith('QEMU',[StringComparison]::OrdinalIgnoreCase)) { continue }
 $item=Get-Item -LiteralPath $path
 if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne $row.bytes) { throw "Changed runtime file: $path" }
 if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $row.sha256) { throw "Changed runtime SHA: $path" }
 $confirmed+=@{path=$path;bytes=$row.bytes;sha256=$row.sha256;QEMU_evidence=$evidence;evidence_field=$field;evidence_value=$value}
}
if (@($confirmed | Where-Object path -eq $targetDisk).Count -ne 1) { throw 'Expected exact confirmed QEMU clone disk' }
$live=Get-CimInstance -Query "SELECT ProcessId,Name,CommandLine FROM Win32_Process WHERE Name='qemu-system-i386.exe' OR Name='qemu-system-x86_64.exe'"
foreach ($p in $live) { if ($p.CommandLine -and $p.CommandLine.ToLowerInvariant().Contains($root.ToLowerInvariant())) { throw 'NT4 QEMU is running' } }
$removed=@()
foreach ($row in $confirmed) {
 $handle=[IO.File]::Open($row.path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None);$handle.Dispose()
 Remove-Item -LiteralPath $row.path -Force
 $removed+=$row
}
$protected=@($proposal.protected)
foreach ($row in $protected) { if ((Get-FileHash -LiteralPath $row.path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $row.sha256) { throw 'Protected NT4 file changed' } }
$bytes=($removed | Measure-Object bytes -Sum).Sum
@{passed=$true;scope='Only runtime files with explicit QEMU engine/mode evidence, and the exact latest 486 QEMU disk';removed=$removed;removed_bytes=$bytes;protected=$protected;shared_QEMU_installation_untouched=$true;other_projects_untouched=$true;historical_JSON_reports_and_source_scripts_retained=$true;directories_removed=0;broader_CPU_name_based_plan_not_executed=$true} | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $resultFile -Encoding utf8
Set-Content -LiteralPath (Join-Path $root 'vm\arith-v23-maxperf30-r2-486\QEMU-DISK-REMOVED.txt') -Value 'QEMU test disk removed at user request. Remaining config/boot auxiliary and JSON test results are historical evidence, not a runnable clone. See documentation/complete-2026-12-03/qemu-cleanup-result.json.' -Encoding utf8
Write-Output "Removed $($removed.Count) explicitly confirmed QEMU runtime files, $bytes bytes. No directories or shared emulator removed."
