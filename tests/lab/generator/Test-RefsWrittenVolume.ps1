# SPDX-License-Identifier: GPL-2.0-only
#
# Windows check of a written ReFS volume (spec 029, part C, T017).
#
#   Test-RefsWrittenVolume.ps1 -OutDir <guest folder> [-Step <file>] [-OpsJson <file>] [-MountOnly] [-V1x] [-Usn] [-Unread] [-Again] [-Disk4k]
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
#   with -Again: mount-again (offline, then online for writing once more),
#               scan-again (manifest-again.json), systemlog-again (the events
#               of the step and of that mount, which systemlog came too early for)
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
# With -V1x (ReFS 1.1 and 1.2 on Server 2012 and 2012 R2, spec 057 T013) there
# is no mount-ro and no refsutil. Between mount-rw and event4 come:
#   scan        every file read, into manifest-rw.json, before anything writes
#   health      Get-Volume Healthy, "fsutil dirty query" NOT Dirty
#   write       create, overwrite, rename and delete files in the folder
#               "wincheck", each read back (not with -Step)
#   remount     offline and online again, health once more, the files written
#               are as they were left
#   scan-after  every file again, into manifest-after.json (not with -Step)
# and ReFS events 133, 135, 138, 140, 515 and 521 at any level fail the run.
# Nothing here is newer than PowerShell 3.0.
#
# With -Unread (a volume upgraded from an older version, its files not opened
# since) mount-ro comes later, and three stages are added:
#   unread-ro       the read-only mount and scan; "readable" says whether Windows
#                   could read every file, "error" why not. Never a failure
#   unread-rw       after mount-rw: every file read, into manifest-rw.json. This
#                   is what converts the records (F-REC-083)
#   mount-ro        as above, now without an excuse
#   mount-rw-again  as mount-rw
#
# With -Usn (spec 057 T081) guest-usn.ps1 lists the volume's change journal
# twice: stage usn-before right after the mount, before anything reads or writes
# the volume, and stage usn-after as the last one before the dismount. It
# leaves before.usn.csv, before.usn-query.txt, after.usn.csv and
# after.usn-query.txt in OutDir; a volume without a journal fails the run.
#
# With -Disk4k (spec 057 T091) the attached disk is a carrier: it holds the bytes
# of a disk with 4096-byte sectors, which Disk4k.cs copies to a VHDX with such
# sectors on C:. Stage disk-4kn attaches that as the test disk before anything
# else, and stage disk-4kn-back, after the dismount, puts what Windows changed
# back into the carrier. The volume is never mounted from the carrier.
#
# With -Pool (spec 056 T014, TR-001) the attached disks are the members of one
# Storage Spaces pool and the test disk is the disk of its space (-SpaceName
# when the pool has more than one). A stage "pool" runs first: the pool (not
# primordial), its spaces and its members Healthy, no storage job, and no
# event other than 207 in the Storage Spaces driver's Operational log; a
# stage "pool-after" repeats the job and event checks before the dismount.
# ReFS events 132 and 133 (a checksum error corrected or not) fail the run
# in this mode (spec 056 OQ-06): Linux writing must never leave copies that
# differ.
#
# Windows PowerShell 5.1 compatible. Never runs a repair mode.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $OutDir,
    [string] $Step,
    [string] $OpsJson,
    [switch] $MountOnly,
    [switch] $Pool,
    [string] $SpaceName,
    [switch] $V1x,
    [switch] $Usn,
    [switch] $Unread,
    [switch] $Again,
    [switch] $Disk4k
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

if ($MountOnly -and $Step) { throw '-MountOnly cannot be combined with -Step' }
if ($MountOnly -and $Usn) { throw '-MountOnly cannot be combined with -Usn' }
if ($Unread -and ($MountOnly -or $V1x)) { throw '-Unread cannot be combined with -MountOnly or -V1x' }
if ($Again -and ($MountOnly -or $V1x -or $Pool)) { throw '-Again cannot be combined with -MountOnly, -V1x or -Pool' }
if ($Disk4k -and $Pool) { throw '-Disk4k cannot be combined with -Pool' }
if ($SpaceName -and -not $Pool) { throw '-SpaceName needs -Pool' }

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

# -Disk4k: the disk in the carrier as a virtual disk with 4096-byte sectors,
# offline, so that nothing mounts it before the stage mount-rw does
function Open-Disk4k {
    $carrier = Get-TestDisk
    if ([string]$carrier.PartitionStyle -ne 'RAW') {
        throw "the carrier has partitions ($($carrier.PartitionStyle)): it is not one"
    }
    $script:carrierNumber = [int]$carrier.Number
    $size = [LinuxRefsLab.Disk4k]::CarrierSize($script:carrierNumber)
    $n = [LinuxRefsLab.Disk4k]::Create((Join-Path $env:SystemDrive 'lab\disk4k.vhdx'), $size)
    $deadline = (Get-Date).AddSeconds(60)
    while (-not (Get-Disk -Number $n -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 1
    }
    $d = Get-Disk -Number $n
    if ([int]$d.LogicalSectorSize -ne 4096) { throw "the virtual disk has sectors of $($d.LogicalSectorSize) bytes" }
    # writable first: Windows may attach it read-only and offline
    if ([bool]$d.IsReadOnly) { Set-Disk -Number $n -IsReadOnly $false }
    if (-not [bool](Get-Disk -Number $n).IsOffline) { Set-Disk -Number $n -IsOffline $true }
    $written = [LinuxRefsLab.Disk4k]::Load($script:carrierNumber, $n)
    Update-Disk -Number $n
    $script:diskNumber = $n
    [ordered]@{ carrier = $script:carrierNumber; number = $n; size = $size; written = $written
        partition_style = [string](Get-Disk -Number $n).PartitionStyle }
}

# -Disk4k: after the dismount, what Windows changed goes to the host
function Save-Disk4k {
    if (-not [bool](Get-Disk -Number $diskNumber).IsOffline) { throw 'the virtual disk is still online' }
    $c = Get-Disk -Number $script:carrierNumber
    if ([bool]$c.IsReadOnly) { Set-Disk -Number $script:carrierNumber -IsReadOnly $false }
    $written = [LinuxRefsLab.Disk4k]::Store($diskNumber, $script:carrierNumber)
    [LinuxRefsLab.Disk4k]::Detach()
    [ordered]@{ written = $written }
}

# -Pool: the one pool that is not primordial
function Get-TestPool {
    $pools = @(Get-StoragePool -IsPrimordial $false -ErrorAction Stop)
    if ($pools.Count -ne 1) { throw "expected exactly one storage pool, found $($pools.Count)" }
    return $pools[0]
}

# -Pool: the space to check (-SpaceName, or the pool's only one)
function Get-TestSpace {
    param($StoragePool)
    $spaces = @(Get-VirtualDisk -StoragePool $StoragePool -ErrorAction Stop)
    if ($SpaceName) {
        $spaces = @($spaces | Where-Object { $_.FriendlyName -eq $SpaceName })
        if ($spaces.Count -ne 1) { throw "no single space named '$SpaceName' in the pool" }
    } elseif ($spaces.Count -ne 1) {
        throw "expected exactly one space in the pool, found $($spaces.Count) (use -SpaceName)"
    }
    return $spaces[0]
}

# -Pool: the disk of the space (attaching a detached space first)
function Get-PoolTestDisk {
    $space = Get-TestSpace (Get-TestPool)
    if ([string]$space.OperationalStatus -eq 'Detached') {
        Write-Log "space $($space.FriendlyName) is detached: Connect-VirtualDisk"
        Connect-VirtualDisk -UniqueId $space.UniqueId
        $script:spaceConnected = $true
    }
    $deadline = (Get-Date).AddSeconds(60)
    $d = $null
    while ((Get-Date) -lt $deadline) {
        $d = Get-Disk -VirtualDisk $space -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($d) { break }
        Start-Sleep -Seconds 2
    }
    if (-not $d) { throw "space $($space.FriendlyName) shows no disk after 60 s" }
    return $d
}

# -Pool: storage jobs and Storage Spaces driver events other than 207 since
# $Since; every finding is an error of stage $Stage
function Test-PoolActivity {
    param([string] $Stage, [datetime] $Since)
    $jobs = @(Get-StorageJob -ErrorAction SilentlyContinue)
    foreach ($j in $jobs) {
        Add-Error $Stage "storage job $($j.Name): $($j.JobState), $($j.PercentComplete) %"
    }
    $logName = 'Microsoft-Windows-StorageSpaces-Driver/Operational'
    $events = New-Object System.Collections.ArrayList
    $log = Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue
    if ($log) {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $logName; StartTime = $Since } `
                -ErrorAction SilentlyContinue | Sort-Object TimeCreated)
        foreach ($e in $ev) {
            $msg = [string]$e.Message
            $null = $events.Add([ordered]@{ time = $e.TimeCreated.ToUniversalTime().ToString('o')
                id = [int]$e.Id; level = [int]$e.Level; message = $msg })
            if ($e.Id -ne 207) {
                $short = $msg.Trim(); if ($short.Length -gt 300) { $short = $short.Substring(0, 300) }
                Add-Error $Stage "Storage Spaces event $($e.Id) level $($e.Level): $short"
            }
        }
    }
    return [ordered]@{ jobs = $jobs.Count; log_present = [bool]$log; events = $events }
}

# -Pool: the boot time (the pool is imported at boot, before this script)
function Get-BootTime {
    $since = $startTime
    try {
        $boot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime
        if ($boot -lt $since) { $since = $boot }
    } catch { }
    return $since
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

# -V1x: the volume is healthy and not dirty; returns what Windows said
function Get-V1xHealth {
    param([string] $Letter)
    $health = [string](Get-Volume -DriveLetter $Letter).HealthStatus
    $dirty = (& fsutil.exe dirty query "$($Letter):" 2>&1 | Out-String).Trim()
    if ($health -ne 'Healthy') { throw "volume ${Letter}: is $health, not Healthy" }
    if ($dirty -notmatch '(?i)is NOT Dirty') { throw "fsutil dirty query: $dirty" }
    return [ordered]@{ health = $health; dirty = $dirty }
}

# -V1x: the content of a file is what it should be
function Assert-V1xHash {
    param([string] $Path, [string] $Expected)
    $got = [LinuxRefsLab.Fs]::HashPath($Path)
    if ($got -ne $Expected) { throw "$Path reads back as $got, expected $Expected" }
}

# -V1x: Windows writes to the volume: files made, changed, renamed, deleted.
# Returns path and hash of the files that stay.
function Invoke-V1xWrites {
    param([string] $Letter)
    $seed = 'wincheck-1'
    $dir = "$($Letter):\wincheck"
    if (Test-Path -LiteralPath $dir) { throw "$dir exists already" }
    [LinuxRefsLab.Fs]::Mkdir($dir)
    [LinuxRefsLab.Fs]::Mkdir("$dir\sub")
    foreach ($f in @(@('small.txt', 10), @('keep.bin', 300000), @('gone.bin', 1048576), @('empty.bin', 0))) {
        [LinuxRefsLab.Fs]::CreateFile("$dir\$($f[0])", $seed, $f[0], [long]$f[1])
        Assert-V1xHash "$dir\$($f[0])" ([LinuxRefsLab.Content]::Sha256Hex($seed, $f[0], [long]0, [long]$f[1]))
    }
    # overwrite a part and write past the end
    [LinuxRefsLab.Fs]::WriteAt("$dir\keep.bin", $seed, 'over', [long]65536, [long]5000)
    [LinuxRefsLab.Fs]::WriteAt("$dir\keep.bin", $seed, 'more', [long]300000, [long]100000)
    if ((Get-Item -LiteralPath "$dir\keep.bin").Length -ne 400000) { throw "$dir\keep.bin is not 400000 bytes" }
    [IO.File]::Move("$dir\small.txt", "$dir\sub\moved.txt")
    foreach ($p in @("$dir\gone.bin", "$dir\empty.bin")) {
        [IO.File]::Delete($p)
        if (Test-Path -LiteralPath $p) { throw "$p is still there after the delete" }
    }
    $kept = New-Object System.Collections.ArrayList
    foreach ($p in @("$dir\keep.bin", "$dir\sub\moved.txt")) {
        $null = $kept.Add([ordered]@{ path = $p; sha256 = [LinuxRefsLab.Fs]::HashPath($p) })
    }
    return [ordered]@{ kept = $kept }
}

# -Usn: the journal as Windows lists it now
function Invoke-UsnList {
    param([string] $Letter, [string] $When)
    if (-not $Letter) { throw 'the volume has no drive letter' }
    $global:LASTEXITCODE = 0
    $text = (& (Join-Path $PSScriptRoot 'guest-usn.ps1') -Drive $Letter -Out $OutDir -Stage $When | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw "change journal: $text" }
    return [ordered]@{ said = $text; csv_bytes = [long](Get-Item -LiteralPath (Join-Path $OutDir "$When.usn.csv")).Length }
}

$diskNumber = -1
$script:spaceConnected = $false
$result['pool_mode'] = [bool]$Pool
try {
    $result.windows = Get-LabWindowsInfo

    # a0. -Pool: the pool, its spaces and members, jobs and driver events
    if ($Pool) { Invoke-Stage 'pool' {
        $p = Get-TestPool
        $spaces = @(Get-VirtualDisk -StoragePool $p)
        $members = @(Get-PhysicalDisk -StoragePool $p)
        if ([string]$p.HealthStatus -ne 'Healthy') { Add-Error 'pool' "pool $($p.FriendlyName) is $($p.HealthStatus) ($($p.OperationalStatus))" }
        if ([bool]$p.IsReadOnly) { Add-Error 'pool' "pool $($p.FriendlyName) is read-only in Windows ($($p.ReadOnlyReason))" }
        foreach ($s in $spaces) {
            if ([string]$s.HealthStatus -ne 'Healthy') { Add-Error 'pool' "space $($s.FriendlyName) is $($s.HealthStatus) ($($s.OperationalStatus))" }
        }
        foreach ($m in $members) {
            if ([string]$m.HealthStatus -ne 'Healthy') { Add-Error 'pool' "member $($m.FriendlyName) is $($m.HealthStatus) ($($m.OperationalStatus))" }
        }
        $activity = Test-PoolActivity 'pool' (Get-BootTime)
        [ordered]@{
            pool = [ordered]@{ name = [string]$p.FriendlyName; health = [string]$p.HealthStatus
                operational = [string]$p.OperationalStatus; read_only = [bool]$p.IsReadOnly }
            spaces = @($spaces | ForEach-Object { [ordered]@{ name = [string]$_.FriendlyName
                health = [string]$_.HealthStatus; operational = [string]$_.OperationalStatus
                resiliency = [string]$_.ResiliencySettingName; copies = [int]$_.NumberOfDataCopies
                provisioning = [string]$_.ProvisioningType; size = [long]$_.Size } })
            members = @($members | ForEach-Object { [ordered]@{ name = [string]$_.FriendlyName
                health = [string]$_.HealthStatus; operational = [string]$_.OperationalStatus } })
            jobs = $activity.jobs; events = $activity.events
        }
    } }

    if ($Disk4k) {
        Invoke-Stage 'disk-4kn' { Open-Disk4k }
        if ($diskNumber -lt 0) { throw 'no disk with 4096-byte sectors to check' }
        $disk = Get-Disk -Number $diskNumber
    } elseif ($Pool) { $disk = Get-PoolTestDisk } else { $disk = Get-TestDisk }
    $diskNumber = [int]$disk.Number
    $result['disk'] = [ordered]@{ number = $diskNumber; size = [long]$disk.Size; partition_style = [string]$disk.PartitionStyle
        space_connected = [bool]$script:spaceConnected }

    # a. read-only mount (it scans, which opens every file: not with -MountOnly)
    $readOnlyScan = {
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
    }
    if ($V1x) {
        Write-Log 'ReFS 1.x: no read-only mount, no refsutil'
    } elseif ($Unread) {
        Invoke-Stage 'unread-ro' {
            try {
                $r = & $readOnlyScan
                [ordered]@{ readable = $true; entries = $r['entries'] }
            } catch {
                [ordered]@{ readable = $false; error = [string]$_.Exception.Message }
            }
        }
    } elseif (-not $MountOnly) { Invoke-Stage 'mount-ro' $readOnlyScan }

    # b. read-write mount
    $letter = $null
    $writeMount = {
        # -V1x: Server 2012 may have left the disk offline at boot; setting
        # what it already has is not known to be harmless there
        if (-not $V1x -or -not [bool](Get-Disk -Number $diskNumber).IsOffline) {
            Set-TestDiskState $diskNumber $true $false
        }
        Set-TestDiskState $diskNumber $false $false
        $script:letter = Get-TestLetter $diskNumber
        Assert-VolumeAnswers $script:letter $diskNumber
        $d = Get-Disk -Number $diskNumber
        [ordered]@{ letter = $script:letter; disk_read_only = [bool]$d.IsReadOnly }
    }
    Invoke-Stage 'mount-rw' $writeMount

    # b1. -Usn: the journal as the volume came
    if ($Usn) { Invoke-Stage 'usn-before' { Invoke-UsnList $script:letter 'before' } }

    # b1a. -Unread: read every file here, then the read-only scan has to pass
    if ($Unread) {
        Invoke-Stage 'unread-rw' {
            $n = Write-Manifest (Join-Path $OutDir 'manifest-rw.json') $script:letter $diskNumber
            [ordered]@{ entries = $n }
        }
        Invoke-Stage 'mount-ro' $readOnlyScan
        Invoke-Stage 'mount-rw-again' $writeMount
    }

    # b2. -MountOnly: leave the mounted volume alone for 60 s (a mount that
    # upgrades does it in this time), without opening anything on it
    if ($MountOnly) {
        Invoke-Stage 'idle' {
            Start-Sleep -Seconds 60
            [ordered]@{ seconds = 60 }
        }
    }

    # b3. -V1x: read, ask, write, mount again, read
    if ($V1x -and -not $MountOnly) {
        Invoke-Stage 'scan' {
            $n = Write-Manifest (Join-Path $OutDir 'manifest-rw.json') $script:letter $diskNumber
            [ordered]@{ entries = $n }
        }
        Invoke-Stage 'health' { Get-V1xHealth $script:letter }
        $script:v1xKept = @()
        if (-not $Step) {
            Invoke-Stage 'write' {
                $w = Invoke-V1xWrites $script:letter
                $script:v1xKept = @($w['kept'])
                $w
            }
        }
        Invoke-Stage 'remount' {
            Set-TestDiskState $diskNumber $true $false
            Set-TestDiskState $diskNumber $false $false
            $old = $script:letter
            $script:letter = Get-TestLetter $diskNumber
            Assert-VolumeAnswers $script:letter $diskNumber
            foreach ($k in $script:v1xKept) {
                Assert-V1xHash ($script:letter + $k['path'].Substring(1)) $k['sha256']
            }
            $h = Get-V1xHealth $script:letter
            $h['letter'] = $script:letter
            $h['letter_before'] = $old
            $h
        }
        if (-not $Step) {
            Invoke-Stage 'scan-after' {
                $n = Write-Manifest (Join-Path $OutDir 'manifest-after.json') $script:letter $diskNumber
                [ordered]@{ entries = $n }
            }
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
    $systemLog = {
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
            # -Pool: 132 (a checksum error Windows corrected from the other
            # copy) fails too: the copies differed (spec 056 OQ-06)
            $key = ($e.Id -eq 133 -or $e.Id -eq 135 -or ($Pool -and $refs -and $e.Id -eq 132))
            # -V1x: more events of ReFS itself (057 RT-2), and only of ReFS:
            # other sources use these numbers too (no network: 134, 135)
            if ($V1x) { $key = $refs -and ($e.Id -in 133, 135, 138, 140, 515, 521) }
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
            # -Pool: 132 and 133 at any level fail as well (spec 056 OQ-06)
            if ($Pool) {
                $opKey = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-ReFS/Operational'
                        Id = 132, 133; StartTime = $since } -ErrorAction SilentlyContinue |
                        Where-Object { $_.Level -notin 1, 2 } | Sort-Object TimeCreated)
                foreach ($e in $opKey) {
                    $msg = [string]$e.Message
                    $null = $opBad.Add([ordered]@{ time = $e.TimeCreated.ToUniversalTime().ToString('o')
                        id = [int]$e.Id; level = [int]$e.Level; message = $msg })
                    $bad++
                    $short = $msg.Trim(); if ($short.Length -gt 300) { $short = $short.Substring(0, 300) }
                    Add-Error 'systemlog' "ReFS Operational event $($e.Id) (copies differed): $short"
                }
            }
        }
        [ordered]@{ count = $list.Count; since = $since.ToUniversalTime().ToString('o')
            error_events = $bad; events = $list; operational_errors = $opBad }
    }
    Invoke-Stage 'systemlog' $systemLog

    # e. refsutil, diagnose only (it opens the volume: not with -MountOnly)
    if (-not $MountOnly -and -not $V1x) { Invoke-Stage 'refsutil' {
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

    # e2. -Pool: the ReFS integrity scrub ("Data Integrity Scan" scheduled
    # task, spec 056 TR-001), run to its end; its own log's errors and
    # warnings since the start fail the run. Repair-Volume -Scan is not
    # supported on ReFS and leaves a failed storage job (2026-12-19).
    if ($Pool -and -not $MountOnly) { Invoke-Stage 'scrub' {
        $path = '\Microsoft\Windows\Data Integrity Scan\'
        $task = Get-ScheduledTask -TaskPath $path -TaskName 'Data Integrity Scan' -ErrorAction SilentlyContinue
        if (-not $task) { return [ordered]@{ ran = $false; note = 'no Data Integrity Scan task' } }
        $since = (Get-Date).ToUniversalTime()
        Start-ScheduledTask -TaskPath $path -TaskName 'Data Integrity Scan'
        $deadline = (Get-Date).AddSeconds(600)
        Start-Sleep -Seconds 5
        while ((Get-ScheduledTask -TaskPath $path -TaskName 'Data Integrity Scan').State -eq 'Running' -and (Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 5
        }
        # the task may end before the scan does: wait for its event 4
        # ("Completed data integrity checks") too, within the same limit
        $filter = @{ LogName = 'Microsoft-Windows-DataIntegrityScan/Admin'; StartTime = $since.ToLocalTime() }
        while (-not @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq 4 }).Count -and (Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 5
        }
        $info = Get-ScheduledTaskInfo -TaskPath $path -TaskName 'Data Integrity Scan'
        $state = [string](Get-ScheduledTask -TaskPath $path -TaskName 'Data Integrity Scan').State
        $ev = @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue)
        $list = @($ev | ForEach-Object { [ordered]@{ id = $_.Id; level = $_.Level; message = ([string]$_.Message).Trim() } })
        foreach ($e in $ev) {
            if ($e.Level -ge 1 -and $e.Level -le 3) { Add-Error 'scrub' "Data Integrity Scan event $($e.Id): $(([string]$e.Message).Trim())" }
        }
        if ($state -eq 'Running' -or -not @($ev | Where-Object { $_.Id -eq 4 }).Count) {
            Add-Error 'scrub' 'the Data Integrity Scan did not complete within 600 s (no event 4)'
        }
        [ordered]@{ ran = $true; state = $state; last_result = $info.LastTaskResult; events = $list }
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

    # f1. -Again: Windows' next mount of what it just wrote
    if ($Again) {
        Invoke-Stage 'mount-again' $writeMount
        Invoke-Stage 'scan-again' {
            $n = Write-Manifest (Join-Path $OutDir 'manifest-again.json') $script:letter $diskNumber
            [ordered]@{ entries = $n }
        }
        Invoke-Stage 'systemlog-again' $systemLog
    }

    # f2. -Pool: no storage job and no new driver event after the checks
    if ($Pool) {
        Invoke-Stage 'pool-after' {
            $p = Get-TestPool
            if ([string]$p.HealthStatus -ne 'Healthy') { Add-Error 'pool-after' "pool $($p.FriendlyName) is $($p.HealthStatus) ($($p.OperationalStatus))" }
            $activity = Test-PoolActivity 'pool-after' $startTime
            [ordered]@{ health = [string]$p.HealthStatus; jobs = $activity.jobs; events = $activity.events }
        }
    }

    # f3. -Usn: the journal after all of it
    if ($Usn) { Invoke-Stage 'usn-after' { Invoke-UsnList $script:letter 'after' } }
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
        if ($Disk4k) { Invoke-Stage 'disk-4kn-back' { Save-Disk4k } }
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
