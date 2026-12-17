# SPDX-License-Identifier: GPL-2.0-only
#
# Windows check of a written ReFS volume (spec 029, part C, T017).
#
#   Test-RefsWrittenVolume.ps1 -OutDir <guest folder> [-Step <file>] [-OpsJson <file>] [-MountOnly]
#
# The test disk (the one attached non-boot, non-system disk, already holding a
# GPT with a ReFS partition) is taken through these stages, each timed:
#   mount-ro    offline, read-only, online: the volume must mount read-only
#               (F-WR-011); scan into manifest-ro.json
#   mount-rw    offline, read-only off, online (writes at once, F-WR-007)
#   event4      ReFS Operational event 4 fields since the start (F-WR-013;
#               Server 2019 has none: recorded)
#   systemlog   System log events of ReFS sources (133, 135, errors, warnings)
#   refsutil    salvage -D and leak /d /v (F-WR-014), diagnose only
#   step        with -Step: Invoke-RefsStep.ps1, then manifest-after.json
#   dismount    disk offline (a clean dismount, F-WR-010)
# With -MountOnly (spec 043 T042) only these stages run: mount-rw, an idle wait of
# 60 s (stage idle), event4, systemlog and dismount. No read-only scan, no
# refsutil, no step: nothing opens a file, so no record is converted by the
# check itself and the volume Windows leaves is what its own mount did.
# Everything goes into OutDir\result.json (written last, "complete": true when
# the script ran to the end; failures are listed in "errors" and the disk is
# taken offline in any case). "passed" is true only when the script ran to the
# end, no stage failed and no error was recorded (so a volume that Windows
# cannot read, or a ReFS error event 133/135 or error level event, fails);
# "failed_stages" names the stages with ok=false. Progress is also written to
# stdout and to OutDir\guest-script.log. Evaluation is not done here.
#
# Windows PowerShell 5.1 compatible. Never runs a repair mode.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $OutDir,
    [string] $Step,
    [string] $OpsJson,
    [switch] $MountOnly
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

if ($MountOnly -and $Step) { throw '-MountOnly cannot be combined with -Step' }

Import-Module (Join-Path $PSScriptRoot 'RefsLab.psm1') -Force

$null = New-Item -ItemType Directory -Force -Path $OutDir
$startTime = Get-Date
$result = [ordered]@{
    schema   = 1
    script   = 'linux-refs-lab Test-RefsWrittenVolume.ps1'
    started  = $startTime.ToUniversalTime().ToString('o')
    windows  = $null
    stages   = [ordered]@{}
    errors   = New-Object System.Collections.ArrayList
    complete = $false
    passed   = $false
    failed_stages = @()
}

$logFile = Join-Path $OutDir 'guest-script.log'
$script:letterAnswers = $false
function Write-Log {
    param([string] $Message)
    $line = '[{0}] {1}' -f (Get-Date).ToString('HH:mm:ss'), $Message
    Write-Host $line
    try { [IO.File]::AppendAllText($logFile, $line + "`r`n") } catch { }
}

function Add-Error {
    param([string] $Stage, [string] $Message)
    $null = $result.errors.Add([ordered]@{ step = $Stage; message = $Message })
    Write-Log "error in ${Stage}: $Message"
}

# Run one stage, timed; a failure is recorded and the run goes on.
function Invoke-Stage {
    param([string] $Name, [scriptblock] $Block)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $entry = [ordered]@{ ok = $true; seconds = 0 }
    Write-Log "stage ${Name}: start"
    try {
        $out = & $Block
        if ($null -ne $out) { $entry['data'] = $out }
    } catch {
        $entry['ok'] = $false
        $entry['error'] = "$($_.Exception.Message)"
        Add-Error $Name "$($_.Exception.Message)"
        Write-Log "position in ${Name}: $($_.InvocationInfo.PositionMessage)"
        Write-Log "stack in ${Name}: $($_.ScriptStackTrace)"
        $entry['position'] = "$($_.InvocationInfo.PositionMessage)"
        $entry['stack'] = "$($_.ScriptStackTrace)"
    }
    $sw.Stop()
    $entry['seconds'] = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    $result.stages[$Name] = $entry
    Write-Log ("stage {0}: {1} ({2} s)" -f $Name, $(if ($entry['ok']) { 'ok' } else { 'FAILED' }), $entry['seconds'])
}

# The test disk: the only disk that is neither boot nor system. (Get-LabRawDisk
# wants a RAW disk; ours already carries a GPT.)
function Get-TestDisk {
    $disks = @(Get-Disk | Where-Object { -not $_.IsBoot -and -not $_.IsSystem })
    if ($disks.Count -ne 1) { throw "expected exactly one data disk, found $($disks.Count)" }
    return $disks[0]
}

# Windows 10 1703 (build 15063) and 1709 (16299): onlining a disk read-only
# there gives the volume no drive letter, and Add-PartitionAccessPath
# -AssignDriveLetter fails with "Not Supported". The diskpart route keeps the
# existing letter, so it is used on these builds.
function Test-DiskpartBuild {
    $b = [Environment]::OSVersion.Version.Build
    return ($b -eq 15063 -or $b -eq 16299)
}

function Invoke-Diskpart {
    param([string[]] $Lines)
    $f = Join-Path $OutDir ('diskpart-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    [IO.File]::WriteAllText($f, (($Lines -join "`r`n") + "`r`n"))
    try {
        $out = & diskpart.exe /s $f 2>&1 | Out-String
        Write-Log "diskpart $($Lines -join '; '): exit $LASTEXITCODE, $($out.Trim())"
        if ($LASTEXITCODE -ne 0) { throw "diskpart failed (exit $LASTEXITCODE): $($out.Trim())" }
    } finally {
        Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
    }
}

function Set-TestDiskState {
    param([int] $Number, [bool] $Offline, [bool] $ReadOnly)
    if ($Offline) {
        Set-Disk -Number $Number -IsOffline $true
        return
    }
    if (Test-DiskpartBuild) {
        # the disk is offline here: set or clear the attribute, then online
        $attr = if ($ReadOnly) { 'attributes disk set readonly' } else { 'attributes disk clear readonly' }
        Invoke-Diskpart @("select disk $Number", 'offline disk noerr', $attr, 'online disk noerr')
        return
    }
    # Change a property only when it differs: Windows 10 1709 answers
    # "Not Supported" to a Set-Disk that sets the value the disk already has.
    $disk = Get-Disk -Number $Number
    if ([bool]$disk.IsReadOnly -ne $ReadOnly) {
        Set-Disk -Number $Number -IsReadOnly $ReadOnly
    }
    if ([bool]$disk.IsOffline) {
        Set-Disk -Number $Number -IsOffline $false
    }
}

# Drive letter of the data partition of the disk; assign one when it has none.
function Get-TestLetter {
    param([int] $Number, [bool] $ReadOnly = $false)
    # On 1703/1709 a read-only disk keeps its letter and cannot be given one
    $waitOnly = $ReadOnly -and (Test-DiskpartBuild)
    $deadline = (Get-Date).AddSeconds(60)
    $p = $null
    while ((Get-Date) -lt $deadline) {
        $p = @(Get-Partition -DiskNumber $Number -ErrorAction SilentlyContinue |
                Where-Object { $_.Type -eq 'Basic' }) | Select-Object -First 1
        if ($p -and (-not $waitOnly -or ($p.DriveLetter -and [int][char]$p.DriveLetter -ne 0))) { break }
        Start-Sleep -Seconds 2
    }
    if (-not $p) { throw 'no basic data partition found on the test disk' }
    if ($waitOnly -and (-not $p.DriveLetter -or [int][char]$p.DriveLetter -eq 0)) {
        throw 'the read-only data partition has no drive letter after 60 s'
    }
    if (-not $waitOnly -and (-not $p.DriveLetter -or [int][char]$p.DriveLetter -eq 0)) {
        Add-PartitionAccessPath -DiskNumber $Number -PartitionNumber $p.PartitionNumber -AssignDriveLetter
        $p = Get-Partition -DiskNumber $Number -PartitionNumber $p.PartitionNumber
    }
    $l = [string]$p.DriveLetter
    if (-not $l) { throw 'the data partition has no drive letter' }
    # wait until the file system answers; the caller decides what a silent
    # volume means (it fails the stage, see Assert-VolumeAnswers)
    $deadline = (Get-Date).AddSeconds(60)
    while (-not (Test-Path -LiteralPath "$($l):\") -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
    $script:letterAnswers = [bool](Test-Path -LiteralPath "$($l):\")
    return $l
}

# What Windows says about the volume, for the message of a failed stage.
function Get-VolumeDiagnostics {
    param([string] $Letter, [int] $Number)
    $parts = New-Object System.Collections.ArrayList
    try {
        $v = Get-Volume -DriveLetter $Letter -ErrorAction Stop
        $null = $parts.Add("volume: FileSystem=$($v.FileSystem) Health=$($v.HealthStatus) Operational=$($v.OperationalStatus) Size=$($v.Size)")
    } catch { $null = $parts.Add("volume: $($_.Exception.Message)") }
    try {
        $d = Get-Disk -Number $Number -ErrorAction Stop
        $null = $parts.Add("disk: IsOffline=$($d.IsOffline) IsReadOnly=$($d.IsReadOnly) Health=$($d.HealthStatus) Operational=$($d.OperationalStatus)")
    } catch { $null = $parts.Add("disk: $($_.Exception.Message)") }
    $null = $parts.Add("Test-Path root: $(Test-Path -LiteralPath "$($Letter):\")")
    try {
        $i = Get-Item -LiteralPath "$($Letter):\" -Force -ErrorAction Stop
        $null = $parts.Add("root attributes: $($i.Attributes)")
    } catch { $null = $parts.Add("root item: $($_.Exception.Message)") }
    try {
        $n = @(Get-ChildItem -LiteralPath "$($Letter):\" -Force -ErrorAction Stop).Count
        $null = $parts.Add("Get-ChildItem root: $n entries")
    } catch { $null = $parts.Add("Get-ChildItem root: $($_.Exception.Message)") }
    return ($parts -join '; ')
}

# A volume whose file system never answers cannot be scanned: fail the stage
# with what Windows says (a volume Windows cannot mount is a finding).
function Assert-VolumeAnswers {
    param([string] $Letter, [int] $Number)
    if (-not $script:letterAnswers) {
        throw "file system on ${Letter}: did not answer within 60 s; $(Get-VolumeDiagnostics $Letter $Number)"
    }
}

# Manifest in the format of New-RefsDataset.ps1 (no seed, no steps).
function Write-Manifest {
    param([string] $Path, [string] $Letter, [int] $Number)
    # reads the data of every file (SHA-256), so Windows meets every damaged
    # page now and logs it; any read error fails the stage
    try {
        $entries = [LinuxRefsLab.Scanner]::Scan("$($Letter):\", $null)
    } catch {
        throw "scan of ${Letter}:\ failed: $($_.Exception.Message); $(Get-VolumeDiagnostics $Letter $Number)"
    }
    $vol = Get-Volume -DriveLetter $Letter
    $refs = Get-LabRefsInfo -DriveLetter $Letter
    $part = Get-Partition -DiskNumber $Number | Where-Object { $_.DriveLetter -eq $Letter } | Select-Object -First 1
    $header = [ordered]@{
        schema    = 1
        generator = 'linux-refs-lab Test-RefsWrittenVolume.ps1'
        content   = 'linux-refs-lab-v1'
        dataset   = 'written-volume'
        windows   = Get-LabWindowsInfo
        volume    = [ordered]@{
            filesystem        = [string]$vol.FileSystem
            label             = [string]$vol.FileSystemLabel
            refs_version      = $refs.refs_version
            refs_driver_max   = $refs.driver_max_version
            cluster_size      = $refs.cluster_size
            size_bytes        = [long]$vol.Size
            partition_offset  = [long]$part.Offset
            fsutil_refsinfo   = $refs.fsutil
        }
        excluded  = [LinuxRefsLab.Scanner]::Excluded
        steps     = @()
    }
    $headerJson = $header | ConvertTo-Json -Depth 6
    $json = $headerJson.TrimEnd().TrimEnd('}').TrimEnd() + ",`n  `"entries`": " +
        [LinuxRefsLab.Json]::Entries($entries) + "`n}`n"
    Write-LabText -Path $Path -Text $json
    return @($entries).Count
}

# Run a program with stdout and stderr captured separately, with a timeout.
function Invoke-Captured {
    param([string] $Exe, [string[]] $Arguments, [int] $TimeoutSeconds = 900)
    $o = Join-Path $OutDir ('cap-' + [guid]::NewGuid().ToString('N') + '.out')
    $e = Join-Path $OutDir ('cap-' + [guid]::NewGuid().ToString('N') + '.err')
    $r = [ordered]@{ command = ($Exe + ' ' + ($Arguments -join ' ')); exit_code = $null
        stdout = ''; stderr = ''; timed_out = $false }
    try {
        $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -NoNewWindow -PassThru `
            -RedirectStandardOutput $o -RedirectStandardError $e
        # read the handle now, or ExitCode stays empty with redirected
        # output (Start-Process -PassThru; seen on the first live run)
        $null = $p.Handle
        if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
            $r.timed_out = $true
            try { $p.Kill() } catch { }
            $p.WaitForExit(10000) | Out-Null
        }
        if ($p.HasExited) { $r.exit_code = $p.ExitCode }
    } catch {
        $r['error'] = "$($_.Exception.Message)"
    }
    if (Test-Path -LiteralPath $o) { $r.stdout = [IO.File]::ReadAllText($o) }
    if (Test-Path -LiteralPath $e) { $r.stderr = [IO.File]::ReadAllText($e) }
    Remove-Item -LiteralPath $o, $e -Force -ErrorAction SilentlyContinue
    return $r
}

# refsutil leak: its snapshot step now and then fails with GLE 21 or 433 on
# Server 2025 (F-WR-014 H-a, Windows behaviour). Rerun up to 2 more times
# before the failure counts; every attempt is logged and kept.
function Invoke-LeakWithRetry {
    param([string] $Exe, [string] $Volume)
    $attempts = @()
    $r = $null
    for ($i = 1; $i -le 3; $i++) {
        $r = Invoke-Captured $Exe @('leak', '/d', '/v', $Volume)
        $text = "$($r.stdout)`n$($r.stderr)"
        $gle = ($r.exit_code -eq 21 -or $r.exit_code -eq 433) -or
               ($text -match '(?i)\b(error|gle|status|code)\W{0,3}(21|433)\b')
        $incomplete = $text -match '(?i)leak\s+detection\s+and\s+fixing\s+did\s+not\s+complete'
        $retry = $gle -and $incomplete -and $i -lt 3
        Write-Log "refsutil leak attempt ${i}: exit $($r.exit_code), gle 21/433 $gle, incomplete $incomplete, retry $retry"
        $attempts += [ordered]@{ attempt = $i; exit_code = $r.exit_code; incomplete = $incomplete; retried = $retry }
        if (-not $retry) { break }
        Start-Sleep -Seconds 5
    }
    $r['attempts'] = $attempts
    return $r
}

$diskNumber = -1
try {
    $result.windows = Get-LabWindowsInfo
    $disk = Get-TestDisk
    $diskNumber = [int]$disk.Number
    $result['disk'] = [ordered]@{ number = $diskNumber; size = [long]$disk.Size; partition_style = [string]$disk.PartitionStyle }

    # a. read-only mount (it scans, which opens every file: not with -MountOnly)
    if (-not $MountOnly) { Invoke-Stage 'mount-ro' {
        Set-TestDiskState $diskNumber $true $false
        Set-TestDiskState $diskNumber $false $true
        $d = Get-Disk -Number $diskNumber
        $l = Get-TestLetter $diskNumber $true
        Assert-VolumeAnswers $l $diskNumber
        $n = Write-Manifest (Join-Path $OutDir 'manifest-ro.json') $l $diskNumber
        $parts = @(Get-Partition -DiskNumber $diskNumber | Where-Object { $_.Type -eq 'Basic' })
        [ordered]@{ letter = $l; disk_read_only = [bool]$d.IsReadOnly; entries = $n
            partition_read_only = [bool]$parts[0].IsReadOnly
            file_system = [string](Get-Volume -DriveLetter $l).FileSystem }
    } }

    # b. read-write mount
    $letter = $null
    Invoke-Stage 'mount-rw' {
        Set-TestDiskState $diskNumber $true $false
        Set-TestDiskState $diskNumber $false $false
        $script:letter = Get-TestLetter $diskNumber
        Assert-VolumeAnswers $script:letter $diskNumber
        $d = Get-Disk -Number $diskNumber
        [ordered]@{ letter = $script:letter; disk_read_only = [bool]$d.IsReadOnly }
    }

    # b2. -MountOnly: leave the mounted volume alone for 60 s (a mount that
    # upgrades does it in this time), without opening anything on it
    if ($MountOnly) {
        Invoke-Stage 'idle' {
            Start-Sleep -Seconds 60
            [ordered]@{ seconds = 60 }
        }
    }

    # c. event 4 of the ReFS Operational log
    Invoke-Stage 'event4' {
        $logName = 'Microsoft-Windows-ReFS/Operational'
        $log = Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue
        if (-not $log) { return [ordered]@{ log_present = $false; events = @() } }
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $logName; Id = 4; StartTime = $startTime } `
                -ErrorAction SilentlyContinue | Sort-Object TimeCreated)
        $list = New-Object System.Collections.ArrayList
        foreach ($e in $ev) {
            $fields = [ordered]@{}
            foreach ($line in ([string]$e.Message -split "`r?`n")) {
                if ($line -match '^\s*([^:]+?)\s*:\s*(.*?)\s*$') { $fields[$Matches[1]] = $Matches[2] }
            }
            $null = $list.Add([ordered]@{ time = $e.TimeCreated.ToUniversalTime().ToString('o'); fields = $fields })
        }
        [ordered]@{ log_present = $true; count = $list.Count; events = $list }
    }

    # d. System log events of ReFS sources, since the guest booted (the disk
    # is attached at boot, so Windows may have mounted it before this script
    # started). Event 133/135, or an error/critical event of a ReFS provider,
    # counts as a failure: Add-Error, so "passed" is false.
    Invoke-Stage 'systemlog' {
        $since = $startTime
        try {
            $boot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime
            if ($boot -lt $since) { $since = $boot }
        } catch { }
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $since } `
                -ErrorAction SilentlyContinue | Sort-Object TimeCreated)
        $list = New-Object System.Collections.ArrayList
        $bad = 0
        foreach ($e in $ev) {
            $refs = ([string]$e.ProviderName -like '*refs*')
            $key = ($e.Id -eq 133 -or $e.Id -eq 135)
            $isBad = ($e.Level -in 1, 2, 3) -and $refs
            if ($refs -or $key) {
                $msg = [string]$e.Message
                $null = $list.Add([ordered]@{ time = $e.TimeCreated.ToUniversalTime().ToString('o')
                    provider = [string]$e.ProviderName; id = [int]$e.Id; level = [int]$e.Level
                    level_name = [string]$e.LevelDisplayName; message = $msg
                    error_or_warning = [bool]$isBad })
                if ($key -or ($refs -and $e.Level -in 1, 2)) {
                    $bad++
                    $short = $msg.Trim(); if ($short.Length -gt 300) { $short = $short.Substring(0, 300) }
                    Add-Error 'systemlog' "ReFS event $($e.Id) level $($e.Level) from $($e.ProviderName): $short"
                }
            }
        }
        # the ReFS Operational log: critical and error events fail as well
        $opBad = New-Object System.Collections.ArrayList
        $opLog = Get-WinEvent -ListLog 'Microsoft-Windows-ReFS/Operational' -ErrorAction SilentlyContinue
        if ($opLog) {
            $opEv = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-ReFS/Operational'
                    Level = 1, 2; StartTime = $since } -ErrorAction SilentlyContinue | Sort-Object TimeCreated)
            foreach ($e in $opEv) {
                $msg = [string]$e.Message
                $null = $opBad.Add([ordered]@{ time = $e.TimeCreated.ToUniversalTime().ToString('o')
                    id = [int]$e.Id; level = [int]$e.Level; message = $msg })
                $bad++
                $short = $msg.Trim(); if ($short.Length -gt 300) { $short = $short.Substring(0, 300) }
                Add-Error 'systemlog' "ReFS Operational event $($e.Id) level $($e.Level): $short"
            }
        }
        [ordered]@{ count = $list.Count; since = $since.ToUniversalTime().ToString('o')
            error_events = $bad; events = $list; operational_errors = $opBad }
    }

    # e. refsutil, diagnose only (it opens the volume: not with -MountOnly)
    if (-not $MountOnly) { Invoke-Stage 'refsutil' {
        $x = "$($script:letter):"
        $work = Join-Path $OutDir ('salvage-work-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $null = New-Item -ItemType Directory -Force -Path $work
        $exe = Join-Path $env:SystemRoot 'System32\refsutil.exe'
        [ordered]@{
            salvage_workdir = $work
            salvage = Invoke-Captured $exe @('salvage', '-D', $x, $work)
            leak    = Invoke-LeakWithRetry $exe $x
        }
    } }

    # f. an operations step, then the scan again
    if ($Step) {
        Invoke-Stage 'step' {
            $ops = $OpsJson
            if (-not $ops) { $ops = Join-Path $OutDir 'ops.json' }
            $global:LASTEXITCODE = 0
            & (Join-Path $PSScriptRoot 'Invoke-RefsStep.ps1') -Step $Step -Root "$($script:letter):\" -OpsJson $ops
            $code = $LASTEXITCODE
            $n = Write-Manifest (Join-Path $OutDir 'manifest-after.json') $script:letter $diskNumber
            if ($code -ne 0 -and $null -ne $code) { Add-Error 'step' "Invoke-RefsStep.ps1 exit code $code" }
            [ordered]@{ exit_code = $code; ops_json = $ops; entries = $n }
        }
    }
} catch {
    Add-Error 'main' "$($_.Exception.Message)"
} finally {
    # g. a clean dismount, whatever happened
    if ($diskNumber -ge 0) {
        Invoke-Stage 'dismount' {
            try { Write-VolumeCache -DriveLetter $script:letter -ErrorAction SilentlyContinue } catch { }
            Set-Disk -Number $diskNumber -IsOffline $true
            [ordered]@{ offline = [bool](Get-Disk -Number $diskNumber).IsOffline }
        }
    }
    $result['finished'] = (Get-Date).ToUniversalTime().ToString('o')
    $result['error_count'] = $result.errors.Count
    $result['complete'] = $true
    $failedStages = @($result.stages.Keys | Where-Object { -not $result.stages[$_]['ok'] })
    $result['failed_stages'] = $failedStages
    $result['passed'] = ($result.errors.Count -eq 0 -and $failedStages.Count -eq 0)
    Write-Log ("done: complete=true passed={0} errors={1}" -f $result['passed'], $result.errors.Count)
    Write-LabText -Path (Join-Path $OutDir 'result.json') -Text ($result | ConvertTo-Json -Depth 10)
}
exit 0
