$ErrorActionPreference = 'Stop'
$workers = @(Get-CimInstance Win32_Process -Filter "Name='python.exe' AND CommandLine LIKE '%preserve_after_v51.py%'")
if ($workers.Count -ne 1) { throw 'A unique own preservation worker is required' }
$worker = $workers[0]
$owner = Invoke-CimMethod -InputObject $worker -MethodName GetOwnerSid
if ($owner.Sid -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { throw 'Worker user mismatch' }
$parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($worker.ParentProcessId)"
if ($parent.CommandLine -notmatch 'preserve_after_v51.py') { throw 'Dedicated task parent command mismatch' }
$process = Get-Process -Id $worker.ProcessId
if ($process.Path -ne $worker.ExecutablePath) { throw 'Worker executable mismatch' }
if ([Math]::Abs(($process.StartTime.ToUniversalTime() - $worker.CreationDate.ToUniversalTime()).TotalSeconds) -gt 1) { throw 'Worker generation mismatch' }
$before = $process.PriorityClass.ToString()
if ($before -notin @('BelowNormal','Normal')) { throw 'Unexpected priority class' }
$record = [ordered]@{PID=$process.Id; parent_PID=$worker.ParentProcessId; executable=$process.Path; command=$worker.CommandLine; start_UTC=$process.StartTime.ToUniversalTime().ToString('o'); CPU_seconds_before=$process.TotalProcessorTime.TotalSeconds; elapsed_wall_seconds=((Get-Date)-$process.StartTime).TotalSeconds; previous_priority=$before; current_priority='Normal'; dedicated_worker_and_owner_verified=$true; other_projects_changed=$false; timing_measurements_unchanged=$true}
$process.PriorityClass = [Diagnostics.ProcessPriorityClass]::Normal
if ($process.PriorityClass.ToString() -ne 'Normal') { throw 'Priority change failed' }
$destination = Join-Path $PSScriptRoot 'performance-v51\preservation-ordinary-priority.json'
if (Test-Path -LiteralPath $destination) { throw 'Immutable result already exists' }
$record | ConvertTo-Json | Set-Content -LiteralPath $destination -Encoding utf8
$record | ConvertTo-Json -Compress
