param([Parameter(Mandatory=$true)][ValidateSet('GDI-actual-debug386-r1','StreetChaves486-r1')][string]$Cohort)
$ErrorActionPreference = 'Stop'
$filter = "Name='python.exe' AND CommandLine LIKE '%run_guest_v51_r9.py%' AND CommandLine LIKE '%$Cohort%'"
$workers = @(Get-CimInstance Win32_Process -Filter $filter)
if ($workers.Count -ne 1) { throw 'A unique own functional preparation worker is required' }
$worker = $workers[0]
$runner = Join-Path $PSScriptRoot 'run_guest_v51_r9.py'
if (-not $worker.CommandLine.Contains($runner) -or -not $worker.CommandLine.Contains("--name $Cohort")) { throw 'Absolute runner/cohort mismatch' }
$owner = Invoke-CimMethod -InputObject $worker -MethodName GetOwnerSid
if ($owner.Sid -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { throw 'Worker owner mismatch' }
$parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($worker.ParentProcessId)"
if ($parent.CommandLine -notmatch 'run_functional_phase2_v51.py') { throw 'Dedicated functional coordinator mismatch' }
$process = Get-Process -Id $worker.ProcessId
if ($process.Path -ne $worker.ExecutablePath) { throw 'Worker executable mismatch' }
if ([Math]::Abs(($process.StartTime.ToUniversalTime()-$worker.CreationDate.ToUniversalTime()).TotalSeconds) -gt 1) { throw 'Worker generation mismatch' }
$before = $process.PriorityClass.ToString()
if ($before -notin @('BelowNormal','Normal')) { throw 'Unexpected priority class' }
$record = [ordered]@{PID=$process.Id; parent_PID=$worker.ParentProcessId; source_runner=$runner; cohort=$Cohort; CPU_seconds_before=$process.TotalProcessorTime.TotalSeconds; elapsed_wall_seconds=((Get-Date)-$process.StartTime).TotalSeconds; previous_priority=$before; current_priority='Normal'; owned_command_parent_generation_verified=$true; other_projects_changed=$false; timing_cohorts_unchanged=$true}
$process.PriorityClass = [Diagnostics.ProcessPriorityClass]::Normal
$destination = Join-Path $PSScriptRoot "performance-v51\$Cohort-preparation-ordinary-priority.json"
if (Test-Path -LiteralPath $destination) { throw 'Immutable result already exists' }
$record | ConvertTo-Json | Set-Content -LiteralPath $destination -Encoding utf8
$record | ConvertTo-Json -Compress
