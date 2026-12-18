$ErrorActionPreference = 'Stop'
$taskHere = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$taskRoot = (Resolve-Path -LiteralPath (Join-Path $taskHere '..\..')).Path
$taskPrefix = $taskRoot.TrimEnd('\') + '\'
$taskManifest = Get-Content -Raw -LiteralPath (Join-Path $taskHere 'manifest.json') | ConvertFrom-Json
$taskRestore = Join-Path $taskHere 'restore_images.py'
$taskVerification = Join-Path $taskHere 'verification-work'
$taskLatest = [IO.Path]::GetFullPath($taskManifest.latest_VM)
$taskProtected = @{}
foreach ($taskRecord in $taskManifest.retained) { $taskProtected[[IO.Path]::GetFullPath($taskRecord.path).ToLowerInvariant()] = $true }
if ($taskManifest.entries.Count -ne 30) { throw 'Unexpected deletion count' }
if (Test-Path -LiteralPath (Join-Path $taskHere 'cleanup-result.json')) { throw 'Historical cleanup result already exists' }
if (-not (Test-Path -LiteralPath (Join-Path $taskHere 'REGENERACION-ES.md'))) { throw 'Regeneration documentation required before deletion' }

function Assert-TaskPath([string] $taskPath) {
    $taskResolved = (Resolve-Path -LiteralPath $taskPath).Path
    if (-not $taskResolved.StartsWith($taskPrefix,[StringComparison]::OrdinalIgnoreCase)) { throw 'Outside NT4 workspace' }
    if ($taskProtected.ContainsKey($taskResolved.ToLowerInvariant())) { throw 'Protected reference or latest VM' }
    if ($taskResolved.StartsWith($taskLatest.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Latest VM must be retained' }
    $taskInfo = Get-Item -LiteralPath $taskResolved
    if ($taskInfo.PSIsContainer -or $taskInfo.Name -notin @('boot-cd-classic.img','disk-cas-lab.img','ntfs-secondary.img')) { throw 'Not a disposable NT4 test image' }
    $taskAncestor = $taskInfo
    while ($taskAncestor.FullName -ne $taskRoot) {
        if ($taskAncestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refuse reparse point' }
        $taskAncestor = Get-Item -LiteralPath (Split-Path -Parent $taskAncestor.FullName)
    }
    return $taskResolved
}

function Assert-NoActiveTest {
    $taskEmulators = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -in @('86Box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe','VirtualBoxVM.exe','vmware-vmx.exe') })
    foreach ($taskEmulator in $taskEmulators) {
        if (-not $taskEmulator.CommandLine) { throw 'Unreadable emulator command line' }
        foreach ($taskEntry in $taskManifest.entries) {
            $taskVm = Split-Path -Parent $taskEntry.path
            if ($taskEmulator.CommandLine.IndexOf($taskVm,[StringComparison]::OrdinalIgnoreCase) -ge 0) { throw 'Disposable disk belongs to an active emulator' }
        }
    }
}

Assert-NoActiveTest
foreach ($taskEntry in $taskManifest.entries) {
    $taskTarget = Assert-TaskPath $taskEntry.path
    if ((Get-Item -LiteralPath $taskTarget).Length -ne $taskEntry.size) { throw 'Source size changed' }
    $taskProbe = [IO.File]::Open($taskTarget,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
    $taskProbe.Dispose()
}
New-Item -ItemType Directory -Path $taskVerification -ErrorAction Stop | Out-Null
$taskVerifyPrefix = (Resolve-Path -LiteralPath $taskVerification).Path.TrimEnd('\') + '\'
$taskRows = @()
$taskVerifyFile = Join-Path $taskHere 'roundtrip-verification.json'
foreach ($taskEntry in $taskManifest.entries) {
    $taskTemporary = Join-Path $taskVerification 'roundtrip.img'
    $taskText = & python $taskRestore restore $taskEntry.key --output $taskTemporary
    if ($LASTEXITCODE -ne 0) { throw 'Disk reconstruction failed; no source images deleted' }
    $taskProof = $taskText | ConvertFrom-Json
    if (-not $taskProof.passed -or $taskProof.sha256 -ne $taskEntry.sha256) { throw 'Unverified reconstruction' }
    $taskResolved = (Resolve-Path -LiteralPath $taskTemporary).Path
    if (-not $taskResolved.StartsWith($taskVerifyPrefix,[StringComparison]::OrdinalIgnoreCase)) { throw 'Temporary verification file escaped' }
    if ((Get-FileHash -LiteralPath $taskResolved -Algorithm SHA256).Hash.ToLowerInvariant() -ne $taskEntry.sha256) { throw 'Independent disk SHA mismatch' }
    Remove-Item -LiteralPath $taskResolved
    $taskRows += $taskProof
    [pscustomobject]@{passed=$false; phase='verifying'; entries=$taskRows} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $taskVerifyFile -Encoding utf8
    Write-Output ('Verified exact disk ' + $taskRows.Count + '/30: ' + $taskEntry.case)
}

$taskIsoTemporary = Join-Path $taskVerification 'restored-v25.iso'
$taskIsoScript = Join-Path $taskRoot 'documentation\recovery\restore_media.py'
$taskIsoText = & python $taskIsoScript v25 --output $taskIsoTemporary
if ($LASTEXITCODE -ne 0) { throw 'Independent ISO recovery failed; no source images deleted' }
$taskIsoProof = $taskIsoText | ConvertFrom-Json
$taskIsoExpected = (Get-FileHash -LiteralPath $taskManifest.latest_ISO -Algorithm SHA256).Hash.ToLowerInvariant()
$taskIsoResolved = (Resolve-Path -LiteralPath $taskIsoTemporary).Path
if (-not $taskIsoResolved.StartsWith($taskVerifyPrefix,[StringComparison]::OrdinalIgnoreCase) -or -not $taskIsoProof.passed -or $taskIsoProof.sha256 -ne $taskIsoExpected) { throw 'ISO round-trip mismatch' }
if ((Get-FileHash -LiteralPath $taskIsoResolved -Algorithm SHA256).Hash.ToLowerInvariant() -ne $taskIsoExpected) { throw 'Independent ISO hash mismatch' }
Remove-Item -LiteralPath $taskIsoResolved
[pscustomobject]@{passed=$true; phase='all exact restorations passed before deletion'; entries=$taskRows; ISO=$taskIsoProof; temporary_outputs_removed=$true} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $taskVerifyFile -Encoding utf8

Assert-NoActiveTest
$taskJournalPath = Join-Path $taskHere 'cleanup-result.json'
$taskDeleteRows = @($taskManifest.entries | ForEach-Object { [pscustomobject]@{path=$_.path;sha256=$_.sha256;bytes=$_.size;deleted=$false} })
$taskReport = [pscustomobject]@{scope=$taskRoot;latest_VM=$taskLatest;latest_ISO=$taskManifest.latest_ISO;ISO_deleted=0;phase='deleting verified old test images';free_before=[IO.DriveInfo]::new('C:\').AvailableFreeSpace;free_after=$null;files=$taskDeleteRows;logical_bytes_removed=0;protected_references_preserved=$false}
$taskReport | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $taskJournalPath -Encoding utf8
foreach ($taskEntry in $taskDeleteRows) {
    $taskTarget = Assert-TaskPath $taskEntry.path
    if ((Get-FileHash -LiteralPath $taskTarget -Algorithm SHA256).Hash.ToLowerInvariant() -ne $taskEntry.sha256) { throw 'Source changed since archival' }
    Remove-Item -LiteralPath $taskTarget
    $taskEntry.deleted = -not (Test-Path -LiteralPath $taskTarget)
    if (-not $taskEntry.deleted) { throw 'Deletion failed' }
    $taskReport.logical_bytes_removed += $taskEntry.bytes
    $taskReport | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $taskJournalPath -Encoding utf8
}
foreach ($taskRecord in $taskManifest.retained) {
    if ((Get-FileHash -LiteralPath $taskRecord.path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $taskRecord.sha256) { throw 'Retained reference changed' }
}
$taskReport.protected_references_preserved = $true
$taskReport.phase = 'complete'
$taskReport.free_after = [IO.DriveInfo]::new('C:\').AvailableFreeSpace
$taskReport | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $taskJournalPath -Encoding utf8
[pscustomobject]@{deleted=@($taskDeleteRows | Where-Object deleted).Count;logical_bytes=$taskReport.logical_bytes_removed;latest_VM=$taskLatest;protected_references_preserved=$true} | ConvertTo-Json
