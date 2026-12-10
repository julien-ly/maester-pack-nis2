function Invoke-MtNis2BuiltInCheck {
    <#
    .SYNOPSIS
    Runs built-in Maester checks and reports their verdict as the result of the calling pack test.

    .DESCRIPTION
    The functions of the checks that ship with Maester are not exported, so a pack test cannot call one.
    Maester's way to reuse a built-in check is Invoke-MtTest -Id: the engine runs the check with the
    configuration of the current run, its settings such as EmergencyAccessAccounts included, and returns its
    result row.

    This helper runs each check named in -Id, in order, and requires all of them. The first rule that applies
    gives the result of the calling test: it fails when one check failed; it ends in error when one check ended
    in error or returned no result row, as when this version of Maester does not have it; it is skipped when one
    check did not reach a verdict (Skipped, NotRun), so a missing licence or
    connection is never read as a failure; it asks for investigation when one check asks for it; otherwise it
    passes. The result text, the skip reason or the error message gives the result of every check.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The IDs of the built-in checks, such as CIS.M365.5.3.1. All of them must pass.
        [Parameter(Mandatory)]
        [string[]] $Id,

        # One or two sentences on what a pass supports for the requirement of the calling test.
        [Parameter(Mandatory)]
        [string] $Reading,

        # Values for the parameters of the check, such as @{ MaximumInactiveDays = 90 }. Only with a single check.
        [Parameter()]
        [hashtable] $Parameter
    )

    if ($Parameter -and $Id.Count -ne 1) { throw 'Invoke-MtNis2BuiltInCheck takes -Parameter with a single check only.' }

    $verdicts = @('Passed', 'Failed', 'Investigate')
    $checks = @(foreach ($checkId in $Id) {
            $run = @{ Id = $checkId }
            if ($Parameter) { $run.Parameter = $Parameter }
            # A check this version of Maester does not have: Invoke-MtTest writes an error and returns no row. The
            # error is caught under any error preference, so the test ends in error with the reason below.
            $row = $null
            $problem = $null
            $mtErrors = $null
            try {
                $row = @(Invoke-MtTest @run -ErrorVariable mtErrors) | Select-Object -First 1
            } catch {
                $problem = [string]$_.Exception.Message
            }
            if (-not $row -and -not $problem -and $mtErrors) { $problem = [string]$mtErrors[0].Exception.Message }
            $result = if ($row) { [string]$row.Result } else { 'Error' }
            $reason = if ($row -and $row.ReasonDetail) { [string]$row.ReasonDetail } elseif ($row) { $result } elseif ($problem) { "Invoke-MtTest did not return a result row: $problem" } else { 'Invoke-MtTest did not return a result row: this version of Maester may not have the check.' }
            $text = if ($row -and $row.ResultDetail -and $row.ResultDetail.TestResult) { [string]$row.ResultDetail.TestResult } else { '' }
            [pscustomobject]@{
                Id     = $checkId
                Result = $result
                # One sentence for a skip reason or an error message.
                Line   = if ($result -in $verdicts) { "The built-in check $($checkId): $result." } elseif ($result -eq 'Error') { "The built-in check $checkId ended in error: $reason" } else { "The built-in check $checkId did not reach a verdict ($result): $reason" }
                # What the result text shows for the check: an error message is escaped, a skip reason keeps Maester's links.
                Body   = if ($result -in $verdicts) { $text } elseif ($result -eq 'Error') { "Ended in error: $(Get-MtSafeMarkdown -Text $reason)" } else { "Did not reach a verdict ($result): $reason" }
            }
        })

    $failed = @($checks | Where-Object { $_.Result -eq 'Failed' }).Count -gt 0
    $errored = @($checks | Where-Object { $_.Result -eq 'Error' }).Count -gt 0
    $open = @($checks | Where-Object { $_.Result -notin $verdicts -and $_.Result -ne 'Error' }).Count -gt 0
    $investigate = @($checks | Where-Object { $_.Result -eq 'Investigate' }).Count -gt 0

    if (-not $failed -and $errored) { throw (@($checks | ForEach-Object { $_.Line }) -join ' ') }
    if (-not $failed -and $open) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (@($checks | ForEach-Object { $_.Line }) -join ' ')
        return $null
    }

    # A reading says what a pass supports; when the run is not a pass, the text says so before the results.
    $lead = if ($failed -or $investigate) { "$Reading This run is not a pass: read the check results below." } else { $Reading }

    if ($checks.Count -eq 1) {
        $text = "Built-in check **$($checks[0].Id)**: $($checks[0].Result). $lead`n`n$($checks[0].Body)"
    } else {
        $summary = @($checks | ForEach-Object { "**$($_.Id)** $($_.Result)" }) -join ', '
        $sections = @($checks | ForEach-Object { "#### $($_.Id)`n`n$($_.Body)" }) -join "`n`n"
        $text = "Built-in checks: $summary. $lead`n`n$sections"
    }

    if ($failed) {
        Add-MtTestResultDetail -Result $text
        return $false
    }
    if ($investigate) {
        Add-MtTestResultDetail -Result $text -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result $text
    return $true
}
