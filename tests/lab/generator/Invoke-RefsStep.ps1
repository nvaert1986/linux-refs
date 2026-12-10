# SPDX-License-Identifier: GPL-2.0-only
#
# Windows executor for step files (spec 029, part B; format v1). The twin of
# tests/lab/w20/run-step.py: same parser (tests/lab/w20/step.py), same data
# (the lab content stream of RefsLab.cs), same ops.json.
#
#   Invoke-RefsStep.ps1 -Step <file> -Root <dir> [-OpsJson <file>] [-KeepGoing]
#
# Every operation opens its own handle, acts and closes it again, so the
# change journal sees the record pattern of F-WR-032 (create: CreateNew,
# write, close; append: open, seek to the end, write, close; and so on).
# Exit status: 0 all ok or unsupported, 1 a failure, 2 usage or a bad step.
#
# On Windows the Win32 calls are used (hard links, named streams, sparse
# zeroing, flushes). On other systems (the host-side test of this script)
# named streams are recorded "unsupported" and sparse ranges are written as
# zeros. Works in Windows PowerShell 5.1 and PowerShell 7.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Step,
    [Parameter(Mandatory = $true)] [string] $Root,
    [string] $OpsJson,
    [switch] $KeepGoing
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'RefsLab.psm1') -Force

$script:OnWindows = ([Environment]::OSVersion.Platform -eq 'Win32NT')
$script:Chunk = 1MB

# ---------------------------------------------------------------------------
# Step format v1 (mirror of step.py)
# ---------------------------------------------------------------------------

function Get-Repr {
    param([string] $Text)
    $q = "'"
    if ($Text.Contains("'") -and -not $Text.Contains('"')) { $q = '"' }
    $body = $Text.Replace('\', '\\').Replace("`n", '\n').Replace("`r", '\r').Replace("`t", '\t')
    if ($q -eq "'") { $body = $body.Replace("'", "\'") }
    return $q + $body + $q
}

function Fail-Parse {
    param([string] $Message)
    throw ('STEPERR:' + $Message)
}

# op -> positional names and the keys with kind and "required"; the order of
# the keys is the order the defaults are filled in (as in step.py OPS)
function New-OpSpec {
    param([string[]] $Positional, [object[]] $Keys)
    return @{ Positional = $Positional; Keys = $Keys }
}

$script:Ops = New-Object Collections.Hashtable ([StringComparer]::Ordinal)
$script:Ops['mkdir'] = New-OpSpec @('path') @()
$script:Ops['create'] = New-OpSpec @('path') @(@('size', 'int', $true), @('pattern', 'pattern', $false), @('seed', 'int', $false))
$script:Ops['write'] = New-OpSpec @('path') @(@('off', 'int', $true), @('len', 'int', $true), @('seed', 'int', $false))
$script:Ops['append'] = New-OpSpec @('path') @(@('len', 'int', $true), @('seed', 'int', $false))
$script:Ops['trunc'] = New-OpSpec @('path') @(, @('size', 'int', $true))
$script:Ops['overwrite'] = New-OpSpec @('path') @(@('size', 'int', $true), @('seed', 'int', $false))
$script:Ops['rename'] = New-OpSpec @('path', 'dst') @()
$script:Ops['link'] = New-OpSpec @('path', 'dst') @()
$script:Ops['stream'] = New-OpSpec @('path') @(@('size', 'int', $true), @('seed', 'int', $false))
$script:Ops['sparse'] = New-OpSpec @('path') @(@('size', 'int', $true), @('zero', 'zero', $true), @('seed', 'int', $false))
$script:Ops['setattr'] = New-OpSpec @('path') @(, @('readonly', 'bit', $true))
$script:Ops['settime'] = New-OpSpec @('path') @(@('atime', 'time', $false), @('mtime', 'time', $false))
$script:Ops['delete'] = New-OpSpec @('path') @()
$script:Ops['rmdir'] = New-OpSpec @('path') @()
$script:Ops['fsync'] = New-OpSpec @('path') @()
$script:Ops['sync'] = New-OpSpec @() @()
$script:StreamRequired = @('stream')
$script:StreamAllowed = @('stream', 'delete')

function Split-StepPath {
    param([string] $Token, [string] $Op, [bool] $AllowStream)
    if ($Token.Contains([string][char]0) -or $Token.Contains('\')) {
        Fail-Parse ('bad character in path ' + (Get-Repr $Token))
    }
    $stream = $null
    $path = $Token
    $colon = $Token.IndexOf(':')
    if ($colon -ge 0) {
        $path = $Token.Substring(0, $colon)
        $stream = $Token.Substring($colon + 1)
        if (-not $AllowStream) {
            Fail-Parse ("$Op does not take a named stream: " + (Get-Repr $Token))
        }
        if ($stream.Length -eq 0 -or $stream.Contains(':') -or $stream.Contains('/')) {
            Fail-Parse ('bad stream name in ' + (Get-Repr $Token))
        }
    } elseif ($script:StreamRequired -ccontains $Op) {
        Fail-Parse ("$Op needs a path with a :stream name: " + (Get-Repr $Token))
    }
    if (-not $path.StartsWith('/', [StringComparison]::Ordinal)) {
        Fail-Parse ('path must be absolute: ' + (Get-Repr $Token))
    }
    if ($path -cne '/') {
        foreach ($comp in $path.Substring(1).Split('/')) {
            if ($comp -ceq '' -or $comp -ceq '.' -or $comp -ceq '..') {
                Fail-Parse ('bad path component in ' + (Get-Repr $Token))
            }
        }
    }
    return @($path, $stream)
}

function ConvertTo-StepInt {
    param([string] $Text, [string] $Name)
    $value = [long]0
    if ($Text -cnotmatch '\A[0-9]+\z' -or
        -not [long]::TryParse($Text, [Globalization.NumberStyles]::None,
            [Globalization.CultureInfo]::InvariantCulture, [ref] $value)) {
        Fail-Parse ("$Name must be a non-negative decimal integer: " + (Get-Repr $Text))
    }
    return $value
}

function ConvertTo-StepZero {
    param([string] $Text)
    $ranges = @()
    foreach ($part in $Text.Split(';')) {
        if ($part -cnotmatch '\A([0-9]+),([0-9]+)\z') {
            Fail-Parse ('zero must be off,len[;off,len...]: ' + (Get-Repr $Text))
        }
        $ranges += , @((ConvertTo-StepInt $Matches[1] 'zero'), (ConvertTo-StepInt $Matches[2] 'zero'))
    }
    return , $ranges
}

# 2026-01-02T03:04:05[.fraction]Z to a UTC DateTime (100 ns resolution)
function ConvertTo-StepTime {
    param([string] $Text)
    $m = [regex]::Match($Text, '\A(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d{1,9})?Z\z',
        [Text.RegularExpressions.RegexOptions]::CultureInvariant)
    if (-not $m.Success) {
        Fail-Parse ('time must look like 2026-01-02T03:04:05Z: ' + (Get-Repr $Text))
    }
    try {
        $dt = New-Object DateTime ([int]$m.Groups[1].Value), ([int]$m.Groups[2].Value),
        ([int]$m.Groups[3].Value), ([int]$m.Groups[4].Value), ([int]$m.Groups[5].Value),
        ([int]$m.Groups[6].Value), ([DateTimeKind]::Utc)
    } catch {
        Fail-Parse ('bad time ' + (Get-Repr $Text) + ': ' + $_.Exception.InnerException.Message)
    }
    if ($m.Groups[7].Success) {
        $frac = $m.Groups[7].Value.Substring(1).PadRight(9, '0').Substring(0, 7)
        $dt = $dt.AddTicks([long]$frac)
    }
    return $dt
}

function Parse-StepLine {
    param([string[]] $Tokens, [long] $DefaultSeed)
    $name = $Tokens[0]
    if (-not $script:Ops.ContainsKey($name)) {
        Fail-Parse ('unknown operation ' + (Get-Repr $name))
    }
    $spec = $script:Ops[$name]
    $positional = @($spec.Positional)
    $keys = @($spec.Keys)
    $args_ = @()
    if ($Tokens.Count -gt 1) { $args_ = @($Tokens[1..($Tokens.Count - 1)]) }
    if ($args_.Count -lt $positional.Count) {
        Fail-Parse ("$name needs " + $positional.Count + ' path argument(s)')
    }
    $op = New-Object Collections.Specialized.OrderedDictionary
    $op.Add('op', $name)
    $stream = $null
    for ($i = 0; $i -lt $positional.Count; $i++) {
        $allow = ($positional[$i] -ceq 'path') -and ($script:StreamAllowed -ccontains $name)
        $parts = Split-StepPath $args_[$i] $name $allow
        $op[$positional[$i]] = $parts[0]
        if ($null -ne $parts[1]) { $stream = $parts[1] }
    }
    if ($null -ne $stream) { $op['stream'] = $stream }
    for ($i = $positional.Count; $i -lt $args_.Count; $i++) {
        $token = $args_[$i]
        $eq = $token.IndexOf('=')
        $key = $null
        $value = $null
        $entry = $null
        if ($eq -ge 0) {
            $key = $token.Substring(0, $eq)
            $value = $token.Substring($eq + 1)
            foreach ($k in $keys) { if ($k[0] -ceq $key) { $entry = $k } }
        }
        if ($null -eq $entry) {
            Fail-Parse ("$name`: unexpected argument " + (Get-Repr $token))
        }
        if ($op.Contains($key)) { Fail-Parse ("$name`: $key given twice") }
        switch ($entry[1]) {
            'int' { $op[$key] = ConvertTo-StepInt $value $key }
            'bit' {
                if ($value -cne '0' -and $value -cne '1') {
                    Fail-Parse ("$key must be 0 or 1: " + (Get-Repr $value))
                }
                $op[$key] = [long]$value
            }
            'zero' { $op[$key] = ConvertTo-StepZero $value }
            'time' { $null = ConvertTo-StepTime $value; $op[$key] = $value }
            'pattern' {
                if ($value -cne 'lab') { Fail-Parse ('only pattern=lab exists: ' + (Get-Repr $value)) }
                $op[$key] = $value
            }
        }
    }
    foreach ($k in $keys) {
        if (-not $op.Contains($k[0])) {
            if ($k[2]) { Fail-Parse ("$name`: missing " + $k[0] + '=') }
            if ($k[0] -ceq 'seed') { $op['seed'] = $DefaultSeed }
            elseif ($k[0] -ceq 'pattern') { $op['pattern'] = 'lab' }
        }
    }
    if ($name -ceq 'settime' -and -not $op.Contains('atime') -and -not $op.Contains('mtime')) {
        Fail-Parse 'settime needs atime= or mtime='
    }
    return $op
}

function Read-StepFile {
    param([string] $Path)
    $text = [IO.File]::ReadAllText($Path, (New-Object Text.UTF8Encoding $false))
    $seed = $null
    $ops = New-Object Collections.ArrayList
    $number = 0
    foreach ($raw in ($text -split "\r\n|\n|\r")) {
        $number++
        $body = ($raw -split '#', 2)[0].Trim()
        if ($body.Length -eq 0) { continue }
        $tokens = @($body -split '\s+' | Where-Object { $_.Length -gt 0 })
        try {
            if ($null -eq $seed) {
                if ($tokens.Count -ne 3 -or $tokens[0] -cne 'step' -or $tokens[1] -cne 'v1' -or
                    -not $tokens[2].StartsWith('seed=', [StringComparison]::Ordinal)) {
                    Fail-Parse "first line must be 'step v1 seed=<n>'"
                }
                $seed = ConvertTo-StepInt $tokens[2].Substring(5) 'seed'
                continue
            }
            [void]$ops.Add((Parse-StepLine $tokens $seed))
        } catch {
            if ($_.Exception.Message -like 'STEPERR:*') {
                throw ('STEPERR:line ' + $number + ': ' + $_.Exception.Message.Substring(8))
            }
            throw
        }
    }
    if ($null -eq $seed) { Fail-Parse "line 1: missing 'step v1 seed=<n>' header" }
    return @{ Seed = $seed; Ops = $ops }
}

# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

# Throw an error that is recorded under the given POSIX-like name.
function Fail-Op {
    param([string] $Name)
    throw ('ERRNO:' + $Name)
}

function Get-FullPath {
    param([string] $StepPath)
    $rel = $StepPath.Substring(1)
    if ($script:OnWindows) { $rel = $rel.Replace('/', '\') }
    if ($rel.Length -eq 0) { return $script:RootPath }
    return $script:RootPath + [IO.Path]::DirectorySeparatorChar + $rel
}

function Get-ErrnoName {
    param($ErrorRecord)
    $e = $ErrorRecord.Exception
    if ($e.Message -match '^ERRNO:(\w+)$') { return $Matches[1] }
    while ($e.InnerException) { $e = $e.InnerException }
    if ($e.Message -match '^ERRNO:(\w+)$') { return $Matches[1] }
    $code = $null
    if ($e -is [ComponentModel.Win32Exception]) { $code = $e.NativeErrorCode }
    elseif (($e.HResult -band 0xFFFF0000) -eq 0x80070000) { $code = $e.HResult -band 0xFFFF }
    if ($null -ne $code) {
        switch ($code) {
            { $_ -in 2, 3 } { return 'ENOENT' }
            5 { return 'EACCES' }
            { $_ -in 80, 183 } { return 'EEXIST' }
            145 { return 'ENOTEMPTY' }
            { $_ -in 39, 112 } { return 'ENOSPC' }
            { $_ -in 32, 33 } { return 'EBUSY' }
            123 { return 'EINVAL' }
            267 { return 'ENOTDIR' }
        }
    }
    if ($e -is [IO.FileNotFoundException] -or $e -is [IO.DirectoryNotFoundException]) { return 'ENOENT' }
    if ($e -is [UnauthorizedAccessException]) { return 'EACCES' }
    $m = $e.Message
    if ($m -match 'already exists') { return 'EEXIST' }
    if ($m -match 'not empty') { return 'ENOTEMPTY' }
    if ($m -match 'No such file|not find') { return 'ENOENT' }
    if ($m -match 'Not a directory') { return 'ENOTDIR' }
    if ($m -match 'Is a directory') { return 'EISDIR' }
    if ($m -match 'Permission denied|Access .* denied') { return 'EACCES' }
    return $e.GetType().Name
}

function Write-StepContent {
    param([IO.FileStream] $Stream, [string] $Seed, [string] $Key, [long] $Offset, [long] $Length)
    $buf = New-Object byte[] $script:Chunk
    $done = [long]0
    $Stream.Position = $Offset
    while ($done -lt $Length) {
        $n = [int][Math]::Min([long]$script:Chunk, $Length - $done)
        [LinuxRefsLab.Content]::Fill($buf, $n, $Offset + $done, $Seed, $Key)
        $Stream.Write($buf, 0, $n)
        $done += $n
    }
}

function Write-StepZeros {
    param([IO.FileStream] $Stream, [long] $Offset, [long] $Length)
    $buf = New-Object byte[] $script:Chunk
    $done = [long]0
    $Stream.Position = $Offset
    while ($done -lt $Length) {
        $n = [int][Math]::Min([long]$script:Chunk, $Length - $done)
        $Stream.Write($buf, 0, $n)
        $done += $n
    }
}

function Open-StepFile {
    param([string] $Path, [IO.FileMode] $Mode, [IO.FileAccess] $Access)
    # bufferSize 1: no extra buffering, each write goes to the handle
    return New-Object IO.FileStream $Path, $Mode, $Access, ([IO.FileShare]::ReadWrite), 1
}

# An existing regular file is needed (write, append, trunc, stream, ...).
function Assert-StepFile {
    param([string] $Path)
    if ([IO.Directory]::Exists($Path)) { Fail-Op 'EISDIR' }
    if (-not [IO.File]::Exists($Path)) { Fail-Op 'ENOENT' }
}

function Invoke-StepOp {
    param($Op, [System.Collections.Generic.List[string]] $Notes)
    $name = $Op['op']
    $full = $null
    $dst = $null
    if ($Op.Contains('path')) { $full = Get-FullPath $Op['path'] }
    if ($Op.Contains('dst')) { $dst = Get-FullPath $Op['dst'] }
    $seed = ''
    if ($Op.Contains('seed')) { $seed = [string]$Op['seed'] }
    $key = ''
    if ($Op.Contains('path')) { $key = $Op['path'].Substring(1) }

    if ($Op.Contains('stream')) {
        if (-not $script:OnWindows) { Fail-Op 'unsupported' }
        if ($name -ceq 'stream') {
            Assert-StepFile $full
            [LinuxRefsLab.StepOps]::WriteStream($full, $Op['stream'], $seed,
                ($key + ':' + $Op['stream']), [long]$Op['size'])
        } else {
            Assert-StepFile $full
            [LinuxRefsLab.StepOps]::DeleteStream($full, $Op['stream'])
        }
        return
    }

    switch ($name) {
        'mkdir' {
            if ([IO.File]::Exists($full) -or [IO.Directory]::Exists($full)) { Fail-Op 'EEXIST' }
            if (-not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($full))) { Fail-Op 'ENOENT' }
            $null = [IO.Directory]::CreateDirectory($full)
        }
        'create' {
            $fs = Open-StepFile $full ([IO.FileMode]::CreateNew) ([IO.FileAccess]::Write)
            try { Write-StepContent $fs $seed $key 0 ([long]$Op['size']) } finally { $fs.Dispose() }
        }
        'write' {
            Assert-StepFile $full
            $fs = Open-StepFile $full ([IO.FileMode]::Open) ([IO.FileAccess]::Write)
            try { Write-StepContent $fs $seed $key ([long]$Op['off']) ([long]$Op['len']) } finally { $fs.Dispose() }
        }
        'append' {
            # FileMode.Append would create a missing file; open, then go to the end
            Assert-StepFile $full
            $fs = Open-StepFile $full ([IO.FileMode]::Open) ([IO.FileAccess]::Write)
            try {
                $off = $fs.Seek(0, [IO.SeekOrigin]::End)
                Write-StepContent $fs $seed $key $off ([long]$Op['len'])
            } finally { $fs.Dispose() }
        }
        'overwrite' {
            # open with truncate (TRUNCATE_EXISTING), then the new content
            Assert-StepFile $full
            $fs = Open-StepFile $full ([IO.FileMode]::Truncate) ([IO.FileAccess]::Write)
            try { Write-StepContent $fs $seed $key 0 ([long]$Op['size']) } finally { $fs.Dispose() }
        }
        'trunc' {
            Assert-StepFile $full
            $fs = Open-StepFile $full ([IO.FileMode]::Open) ([IO.FileAccess]::Write)
            try { $fs.SetLength([long]$Op['size']) } finally { $fs.Dispose() }
        }
        'rename' {
            $srcDir = [IO.Directory]::Exists($full)
            if (-not $srcDir -and -not [IO.File]::Exists($full)) { Fail-Op 'ENOENT' }
            if ($full -ceq $dst) { return }
            $dstDir = [IO.Directory]::Exists($dst)
            $dstFile = [IO.File]::Exists($dst)
            if ($dstFile -and $srcDir) { Fail-Op 'ENOTDIR' }
            if ($dstDir -and -not $srcDir) { Fail-Op 'EISDIR' }
            if ($dstDir) {
                # a directory replaces an empty directory only
                if (@([IO.Directory]::EnumerateFileSystemEntries($dst)).Count -gt 0) { Fail-Op 'ENOTEMPTY' }
                [IO.Directory]::Delete($dst)
                $Notes.Add('target directory deleted before the rename')
            }
            if ($srcDir) {
                [IO.Directory]::Move($full, $dst)
            } elseif ($script:OnWindows) {
                [LinuxRefsLab.StepOps]::MoveReplace($full, $dst)
            } else {
                [IO.File]::Move($full, $dst, $true)
            }
        }
        'link' {
            if ([IO.Directory]::Exists($full)) { Fail-Op 'EPERM' }
            if (-not [IO.File]::Exists($full)) { Fail-Op 'ENOENT' }
            if ($script:OnWindows) {
                [LinuxRefsLab.Fs]::HardLink($dst, $full)
            } else {
                if ([IO.File]::Exists($dst) -or [IO.Directory]::Exists($dst)) { Fail-Op 'EEXIST' }
                if (-not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($dst))) { Fail-Op 'ENOENT' }
                $null = New-Item -ItemType HardLink -Path $dst -Target $full -ErrorAction Stop
            }
        }
        'sparse' {
            $exists = [IO.File]::Exists($full)
            if ([IO.Directory]::Exists($full)) { Fail-Op 'EISDIR' }
            $size = [long]$Op['size']
            if ($script:OnWindows) {
                $offs = [long[]]@($Op['zero'] | ForEach-Object { $_[0] })
                $lens = [long[]]@($Op['zero'] | ForEach-Object { $_[1] })
                [LinuxRefsLab.StepOps]::Sparse($full, $seed, $key, $size, (-not $exists), $offs, $lens)
            } else {
                if ($exists) {
                    $fs = Open-StepFile $full ([IO.FileMode]::Open) ([IO.FileAccess]::Write)
                } else {
                    $fs = Open-StepFile $full ([IO.FileMode]::CreateNew) ([IO.FileAccess]::Write)
                }
                try {
                    if ($exists) { $fs.SetLength($size) } else { Write-StepContent $fs $seed $key 0 $size }
                    foreach ($z in $Op['zero']) { Write-StepZeros $fs ([long]$z[0]) ([long]$z[1]) }
                } finally { $fs.Dispose() }
                $Notes.Add('no sparse files here, wrote zeros')
            }
        }
        'setattr' {
            $a = [IO.File]::GetAttributes($full)
            if ($Op['readonly'] -eq 1) {
                $a = $a -bor [IO.FileAttributes]::ReadOnly
            } else {
                $a = $a -band (-bnot [IO.FileAttributes]::ReadOnly)
            }
            if ([int]$a -eq 0) { $a = [IO.FileAttributes]::Normal }
            [IO.File]::SetAttributes($full, $a)
        }
        'settime' {
            $isDir = [IO.Directory]::Exists($full)
            if (-not $isDir -and -not [IO.File]::Exists($full)) { Fail-Op 'ENOENT' }
            if ($Op.Contains('atime')) {
                $t = ConvertTo-StepTime $Op['atime']
                if ($isDir) { [IO.Directory]::SetLastAccessTimeUtc($full, $t) } else { [IO.File]::SetLastAccessTimeUtc($full, $t) }
            }
            if ($Op.Contains('mtime')) {
                $t = ConvertTo-StepTime $Op['mtime']
                if ($isDir) { [IO.Directory]::SetLastWriteTimeUtc($full, $t) } else { [IO.File]::SetLastWriteTimeUtc($full, $t) }
            }
        }
        'delete' {
            Assert-StepFile $full
            [IO.File]::Delete($full)
        }
        'rmdir' {
            if ([IO.File]::Exists($full)) { Fail-Op 'ENOTDIR' }
            [IO.Directory]::Delete($full, $false)
        }
        'fsync' {
            if (-not [IO.File]::Exists($full) -and -not [IO.Directory]::Exists($full)) { Fail-Op 'ENOENT' }
            if ($script:OnWindows) {
                if (-not [LinuxRefsLab.StepOps]::FlushPath($full)) {
                    $Notes.Add('read-only file: cannot be flushed through a handle')
                }
            } elseif ([IO.Directory]::Exists($full)) {
                $Notes.Add('directory flush skipped')
            } else {
                $fs = Open-StepFile $full ([IO.FileMode]::Open) ([IO.FileAccess]::Read)
                try { $fs.Flush($true) } finally { $fs.Dispose() }
            }
        }
        'sync' {
            if ($script:OnWindows) {
                if ($script:RootPath -match '^([A-Za-z]):') {
                    [LinuxRefsLab.Fs]::FlushVolume($Matches[1])
                } else {
                    $Notes.Add('no drive letter in -Root, volume flush skipped')
                }
            } else {
                $sync = Get-Command sync -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($sync) { & $sync.Source } else { $Notes.Add('no sync command') }
            }
        }
        default { throw "unhandled op $name" }
    }
}

# ---------------------------------------------------------------------------
# ops.json (same layout as run-step.py: json.dump(indent=1))
# ---------------------------------------------------------------------------

function ConvertTo-JsonString {
    param([string] $Text)
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($c in $Text.ToCharArray()) {
        switch ($c) {
            '"' { [void]$sb.Append('\"') }
            '\' { [void]$sb.Append('\\') }
            "`n" { [void]$sb.Append('\n') }
            "`r" { [void]$sb.Append('\r') }
            "`t" { [void]$sb.Append('\t') }
            default {
                if ([int]$c -lt 32 -or [int]$c -gt 126) {
                    [void]$sb.Append(('\u{0:x4}' -f [int]$c))
                } else {
                    [void]$sb.Append($c)
                }
            }
        }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function ConvertTo-OpsJson {
    param($Value, [int] $Level)
    $pad = ' ' * ($Level + 1)
    $end = ' ' * $Level
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [string]) { return ConvertTo-JsonString $Value }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [System.Collections.IDictionary]) {
        if ($Value.Count -eq 0) { return '{}' }
        $items = @()
        foreach ($k in $Value.Keys) {
            $items += ($pad + (ConvertTo-JsonString ([string]$k)) + ': ' + (ConvertTo-OpsJson $Value[$k] ($Level + 1)))
        }
        return "{`n" + ($items -join ",`n") + "`n" + $end + '}'
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $list = @($Value)
        if ($list.Count -eq 0) { return '[]' }
        $items = @()
        foreach ($v in $list) { $items += ($pad + (ConvertTo-OpsJson $v ($Level + 1))) }
        return "[`n" + ($items -join ",`n") + "`n" + $end + ']'
    }
    return ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0}', $Value))
}

function Get-UnixNs {
    return ([DateTime]::UtcNow.Ticks - 621355968000000000L) * 100
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

try {
    $stepData = Read-StepFile $Step
} catch {
    if ($_.Exception.Message -like 'STEPERR:*') {
        [Console]::Error.WriteLine('Invoke-RefsStep.ps1: ' + $_.Exception.Message.Substring(8))
        exit 2
    }
    throw
}
if (-not [IO.Directory]::Exists($Root)) {
    [Console]::Error.WriteLine('Invoke-RefsStep.ps1: not a directory: ' + $Root)
    exit 2
}
$sep = [IO.Path]::DirectorySeparatorChar
$script:RootPath = [IO.Path]::GetFullPath($Root)
if ($script:RootPath.Length -gt 1 -and $script:RootPath.EndsWith([string]$sep)) {
    $script:RootPath = $script:RootPath.Substring(0, $script:RootPath.Length - 1)
}
# the root of a drive ("X:\") must keep its separator for GetFullPath rules
if ($script:OnWindows -and $script:RootPath -match '^[A-Za-z]:$') { $script:RootPath += '\' }
if ($script:OnWindows -and $script:RootPath.EndsWith('\')) {
    $script:RootPath = $script:RootPath.Substring(0, $script:RootPath.Length - 1)
}

$records = New-Object Collections.ArrayList
$index = 0
foreach ($op in $stepData.Ops) {
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $start = Get-UnixNs
    $result = 'ok'
    try {
        Invoke-StepOp $op $notes
    } catch {
        $result = Get-ErrnoName $_
    }
    $end = Get-UnixNs
    $opArgs = New-Object Collections.Specialized.OrderedDictionary
    foreach ($k in $op.Keys) { if ($k -cne 'op') { $opArgs[$k] = $op[$k] } }
    $rec = New-Object Collections.Specialized.OrderedDictionary
    $rec['index'] = $index
    $rec['op'] = $op['op']
    $rec['args'] = $opArgs
    $rec['start_ns'] = $start
    $rec['end_ns'] = $end
    $rec['return'] = $result
    if ($notes.Count -gt 0) { $rec['notes'] = @($notes | Sort-Object -Unique -CaseSensitive) }
    [void]$records.Add($rec)
    $index++
    if ($result -ne 'ok' -and $result -ne 'unsupported' -and -not $KeepGoing) { break }
}

if ($OpsJson) {
    $json = ConvertTo-OpsJson $records.ToArray() 0
    [IO.File]::WriteAllText([IO.Path]::GetFullPath($OpsJson), $json + "`n", (New-Object Text.UTF8Encoding $false))
}
$failed = @($records | Where-Object { $_['return'] -ne 'ok' -and $_['return'] -ne 'unsupported' })
$unsupported = @($records | Where-Object { $_['return'] -eq 'unsupported' }).Count
Write-Output ('Invoke-RefsStep: {0} of {1} ops run, {2} unsupported, {3} failed' -f
    $records.Count, $stepData.Ops.Count, $unsupported, $failed.Count)
foreach ($r in $failed) {
    [Console]::Error.WriteLine(('  op {0} {1}: {2}' -f $r['index'], $r['op'], $r['return']))
}
if ($failed.Count -gt 0) { exit 1 }
exit 0
