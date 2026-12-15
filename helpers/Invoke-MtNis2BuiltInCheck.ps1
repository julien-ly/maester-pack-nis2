function Invoke-MtNis2BuiltInCheck {
    <#
    .SYNOPSIS
    Runs built-in Maester checks and reports their verdict as the result of the calling pack test.

    .DESCRIPTION
    The functions of the checks that ship with Maester are not exported, so a pack test cannot call one.
    Maester's way to reuse a built-in check is Invoke-MtTest -Id: the engine runs the check with the
    configuration of the current run, its settings such as EmergencyAccessAccounts included, and returns its
    result row.

    This helper runs each check named in -Id, in order, and requires all of them. Before running a check, it looks
    it up with Get-MtTest: a check that the installed Maester does not have, or that does not take a parameter
    passed in -Parameter, is not run and counts as not reaching a verdict, with the version of Maester in the
    reason, as when a later Maester renames or removes it. A check that ends in error because access was denied
    (401, 403) counts the same way. The first rule that applies gives the result of the calling test: it fails
    when one check failed; it ends in error when one check ended in error or returned no result row; it is
    skipped when one check did not reach a verdict (Skipped, NotRun, or the cases above), so a missing licence,
    permission or connection is never read as a failure; it asks for investigation when one check asks for it;
    otherwise it passes. The result text, the skip reason or the error message gives the result of every check.

    The result text opens with the reading and one sentence on what the run does not read: identities outside
    the Microsoft Entra tenant, or, when the checks are Active Directory checks (AD-*), anything outside the
    domain, or the sentence that the calling test passes in -Scope. A test runs checks of one kind only.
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
        [hashtable] $Parameter,

        # One sentence on what the run does not read, in place of the sentence on identities. Ignored for Active Directory checks.
        [Parameter()]
        [string] $Scope
    )

    if ($Parameter -and $Id.Count -ne 1) { throw 'Invoke-MtNis2BuiltInCheck takes -Parameter with a single check only.' }

    # What the run does not read, said once after the reading. Active Directory checks read one domain.
    $adChecks = @($Id | Where-Object { $_ -like 'AD-*' }).Count
    if ($adChecks -and $adChecks -ne $Id.Count) { throw 'Invoke-MtNis2BuiltInCheck takes Active Directory checks and other checks in separate tests.' }
    $scope = if ($adChecks) {
        'Only this Active Directory domain is read: other domains and forests, Microsoft Entra ID and other directories are not.'
    } elseif ($Scope) {
        $Scope
    } else {
        'Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.'
    }

    $verdicts = @('Passed', 'Failed', 'Investigate')
    $maester = Get-Module -Name Maester | Sort-Object Version -Descending | Select-Object -First 1
    $version = if ($maester) { [string]$maester.Version } else { 'unknown' }
    $checks = @(foreach ($checkId in $Id) {
            # A check that this version of Maester does not have, or that does not take the parameter passed to it,
            # is not run: the test is skipped with the reason, never failed or ended in error.
            $known = @(Get-MtTest -Id $checkId -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq $checkId }) | Select-Object -First 1
            $missing = if (-not $known) {
                "the installed Maester ($version) does not have it"
            } elseif ($Parameter -and $known.PSObject.Properties['Parameters']) {
                $names = @($known.Parameters | ForEach-Object { [string]$_.Name })
                $absent = @($Parameter.Keys | Where-Object { [string]$_ -notin $names })
                if ($absent) { "in the installed Maester ($version) it takes no parameter $($absent -join ', ')" }
            }
            if ($missing) {
                [pscustomobject]@{
                    Id     = $checkId
                    Result = 'NotRun'
                    Line   = "The built-in check $checkId was not run: $missing."
                    Body   = "Not run: $missing."
                }
                continue
            }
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
            $errorText = if ($row -and $row.PSObject.Properties['ErrorRecord'] -and $row.ErrorRecord) { [string]$row.ErrorRecord } else { '' }
            $reason = if ($row -and $row.ReasonDetail) { [string]$row.ReasonDetail } elseif ($row) { $result } elseif ($problem) { "Invoke-MtTest did not return a result row: $problem" } else { 'Invoke-MtTest did not return a result row: this version of Maester may not have the check.' }
            # Access denied is a missing permission, not a fault of the check: the test is skipped with the reason.
            if ($result -eq 'Error' -and (("$reason $errorText") -match '\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|Access is denied')) {
                [pscustomobject]@{
                    Id     = $checkId
                    Result = 'NotRun'
                    Line   = "The built-in check $checkId could not read what it needs, access was denied: $reason"
                    Body   = "Not run to a verdict, access was denied: $(Get-MtSafeMarkdown -Text $reason)"
                }
                continue
            }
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
    $lead = if ($failed -or $investigate) { "$Reading $scope This run is not a pass: read the check results below." } else { "$Reading $scope" }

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
