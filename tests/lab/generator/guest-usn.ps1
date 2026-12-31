# SPDX-License-Identifier: GPL-2.0-only
#
# What Windows says of the change journal of a volume (spec 057 T081).
#
#   guest-usn.ps1 -Drive <letter> -Out <guest folder> -Stage before|after
#
# Writes Out\STAGE.usn-query.txt (fsutil usn queryjournal, then its exit code)
# and Out\STAGE.usn.csv (fsutil usn readjournal csv: every record), the input
# of usn-check.py. The fsutil of Server 2012 has no readjournal: when it fails,
# the records are read with FSCTL_READ_USN_JOURNAL (LinuxRefsLab.Usn) into the
# same file. Run by Test-RefsWrittenVolume.ps1 -Usn (wincheck.sh --usn).
# Exit status 1 when there is no journal or neither way can read it.
# Nothing here is newer than PowerShell 3.0.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Drive,
    [Parameter(Mandatory = $true)] [string] $Out,
    [Parameter(Mandatory = $true)] [string] $Stage
)

$ErrorActionPreference = 'Continue'
$query = Join-Path $Out "$Stage.usn-query.txt"
$csv = Join-Path $Out "$Stage.usn.csv"
# cmd writes the files: what fsutil prints, byte for byte
cmd /c "fsutil usn queryjournal ${Drive}: > $query 2>&1"
$q = $LASTEXITCODE
Add-Content -LiteralPath $query -Value "exit code $q"
cmd /c "fsutil usn readjournal ${Drive}: csv > $csv 2>&1"
$r = $LASTEXITCODE
$own = ''
if ($q -eq 0 -and $r -ne 0) {
    try {
        if (-not ('LinuxRefsLab.Usn' -as [type])) {
            Import-Module (Join-Path $PSScriptRoot 'RefsLab.psm1') -ErrorAction Stop
        }
        [IO.File]::WriteAllText($csv, [LinuxRefsLab.Usn]::List($Drive), [Text.Encoding]::UTF8)
        $own = '; read with FSCTL_READ_USN_JOURNAL instead'
        $r = 0
    } catch {
        $own = "; FSCTL_READ_USN_JOURNAL: $($_.Exception.Message)"
    }
}
Write-Output "${Stage}: exit code of queryjournal $q, of readjournal $LASTEXITCODE$own"
if ($q -ne 0 -or $r -ne 0) { exit 1 }
exit 0
