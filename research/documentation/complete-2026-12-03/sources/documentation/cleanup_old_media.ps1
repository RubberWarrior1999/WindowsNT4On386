param([switch]$Execute)
$ErrorActionPreference='Stop'
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$downloadsRoot=[IO.Path]::GetFullPath((Join-Path $projectRoot '..'))
$planPath=Join-Path $PSScriptRoot 'complete-2026-12-03\cleanup-plan.json'
$resultPath=Join-Path $PSScriptRoot 'complete-2026-12-03\cleanup-result.json'
$plan=Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json
$verification=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'recovery\verification.json') -Raw | ConvertFrom-Json
if (-not $verification.passed) { throw 'Recovery verification is missing' }
$catalog=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'complete-2026-12-03\catalog-summary.json') -Raw | ConvertFrom-Json
if ($catalog.errors.Count -ne 0) { throw 'Documentation catalog contains errors' }
foreach ($manual in @('MANUAL-ES.md','MANUAL-EN.md','REGENERAR-ES.md','REGENERATE-EN.md')) {
 if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot "complete-2026-12-03\$manual") -PathType Leaf)) { throw "Missing manual $manual" }
}
# Validate final absolute paths and the preserved inputs before any deletion.
$checked=@()
foreach ($row in $plan.items) {
 $absolute=[IO.Path]::GetFullPath($row.path)
 $isProject=$absolute.StartsWith($projectRoot+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)
 $isNamedIso=([IO.Path]::GetDirectoryName($absolute) -eq $downloadsRoot) -and ([IO.Path]::GetFileName($absolute) -like 'Windows NT 4.0*.iso*')
 if (-not ($isProject -or $isNamedIso)) { throw "Path outside explicit NT4 scope: $absolute" }
 $file=Get-Item -LiteralPath $absolute
 if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point refused: $absolute" }
 if ($file.PSIsContainer -or $file.Length -ne $row.bytes) { throw "Changed file: $absolute" }
 if ((Get-FileHash -LiteralPath $absolute -Algorithm SHA256).Hash.ToLowerInvariant() -ne $row.sha256) { throw "Changed SHA-256: $absolute" }
 $checked+=@{path=$absolute;action=$row.action;kind=$row.kind;bytes=$row.bytes;sha256=$row.sha256}
}
if (-not $Execute) { $checked | Where-Object action -eq 'delete' | Select-Object path,bytes,kind; return }
if (Test-Path -LiteralPath $resultPath) { throw 'Cleanup result already exists; preserve audit trail' }
$processes=Get-CimInstance -Query "SELECT ProcessId,Name,CommandLine FROM Win32_Process WHERE Name='86Box.exe' OR Name='qemu-system-i386.exe'"
foreach ($process in $processes) {
 if ($process.CommandLine -and $process.CommandLine.Contains($projectRoot)) { throw "An NT4 emulator is running: $($process.ProcessId). Its files must remain untouched." }
}
$removed=@()
try {
 foreach ($row in $checked | Where-Object action -eq 'delete') {
  # Exclusive-open check catches an image used by another process. File deletion
  # stays in PowerShell, uses a literal checked file path, and is never recursive.
  $handle=[IO.File]::Open($row.path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
  $handle.Dispose()
  Remove-Item -LiteralPath $row.path -Force
  $removed+=$row
 }
 $kept=@($checked | Where-Object action -eq 'preserve')
 foreach ($row in $kept) {
  if (-not (Test-Path -LiteralPath $row.path -PathType Leaf)) { throw "Preserved file missing: $($row.path)" }
  if ((Get-FileHash -LiteralPath $row.path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $row.sha256) { throw "Preserved file changed: $($row.path)" }
 }
 foreach ($group in @($removed | Where-Object kind -eq 'obsolete VM disk' | Group-Object { [IO.Path]::GetDirectoryName($_.path) })) {
  $text="Old NT4 test disk removed at user request. Configuration and reports are historical evidence. See documentation/complete-2026-12-03/cleanup-result.json and regeneration manuals. Do not interpret this configuration as a currently available VM.`r`n"+($group.Group.path -join "`r`n")
  Set-Content -LiteralPath (Join-Path $group.Name 'OLD-TEST-DISKS-REMOVED.txt') -Value $text -Encoding utf8
 }
 $result=@{passed=$true;removed=$removed;preserved=$kept;old_artifacts_bytes=$plan.old_artifacts_bytes;temporary_verification_bytes=$plan.temporary_verification_bytes;recovery_package_bytes=$plan.recovery_package_bytes;scope=$plan.scope;recursive_delete=$false;documented_before_deletion=$true}
 $result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $resultPath -Encoding utf8
 Write-Output "Removed $($removed.Count) checked files; preserved $($kept.Count) protected files."
} catch {
 @{passed=$false;removed=$removed;error=$_.Exception.Message} | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $resultPath -Encoding utf8
 throw
}
