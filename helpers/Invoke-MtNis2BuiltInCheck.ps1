function Invoke-MtNis2BuiltInCheck {
    <#
    .SYNOPSIS
    Runs built-in Maester checks and reports their verdict as the result of the calling pack test.

    .DESCRIPTION
    A local result counts alongside the native checks. An unconfirmed CIS mapping cannot pass. It skips
    the test unless another check failed, raised an error or already needs investigation.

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

        [Parameter()]
        [string] $ReadingV8,

        # Values for the parameters of the check, such as @{ MaximumInactiveDays = 90 }. Only with a single check.
        [Parameter()]
        [hashtable] $Parameter,

        # One sentence on what the run does not read, in place of the sentence on identities. Only AD-DC-02 overrides the default scope for Active Directory.
        [Parameter()]
        [string] $Scope,

        # One result from the pack itself. It has the same weight as a built-in check.
        [Parameter()]
        [ValidateNotNull()]
        [pscustomobject] $LocalCheck
    )

    if ($Parameter -and $Id.Count -ne 1) { throw 'Invoke-MtNis2BuiltInCheck takes -Parameter with a single check only.' }

    # What the run does not read, said once after the reading. Active Directory checks read one domain.
    $adChecks = @($Id | Where-Object { $_ -like 'AD-*' }).Count
    if ($adChecks -and $adChecks -ne $Id.Count) { throw 'Invoke-MtNis2BuiltInCheck takes Active Directory checks and other checks in separate tests.' }
    $scope = if ($Id -contains 'AD-DC-02') {
        $Scope
    } elseif ($adChecks) {
        'Only this Active Directory domain is read: other domains and forests, Microsoft Entra ID and other directories are not.'
    } elseif ($Scope) {
        $Scope
    } else {
        'Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.'
    }

    $verdicts = @('Passed', 'Failed', 'Investigate')
    $maester = Get-Module -Name Maester | Sort-Object Version -Descending | Select-Object -First 1
    $version = if ($maester) { [string]$maester.Version } else { 'unknown' }
    # Use these IDs as catalogue markers. Each of the five parents requests just one marker.
    $v7 = @{
        'CIS.M365.5.2.2.1' = 'Test-MtCisMfaForAdminRole'
        'CIS.M365.5.2.2.2' = 'Test-MtCisMfaForEveryUser'
        'CIS.M365.5.2.2.5' = 'Test-MtCisPhishingResistantMfaForAdmin'
        'CIS.M365.5.2.2.6' = 'Test-MtCisUserRiskPolicy'
        'CIS.M365.8.6.1'   = 'Test-MtCisTeamsReportSecurityConcerns'
    }
    $direct = $false
    $mappingUnknown = $false
    $checks = @(foreach ($checkId in $Id) {
            # A check that this version of Maester does not have, or that does not take the parameter passed to it,
            # is not run: the test is skipped with the reason, never failed or ended in error.
            if ($checkId -eq 'CIS.M365.7.2.9') {
                # Both numbers exist in both editions. Only one still checks guest access expiration.
                $expiry = @(foreach ($candidate in 'CIS.M365.7.2.9', 'CIS.M365.7.2.8') {
                        $exact = @(Get-MtTest -Id $candidate -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq $candidate })
                        if ($exact.Count -eq 1 -and $exact[0].IsValid -and $exact[0].FunctionName -eq 'Test-MtCisSpoGuestAccessExpiry') {
                            $exact[0]
                        }
                    })
                if ($expiry.Count -eq 1) { $checkId = $expiry[0].Id }
                $matchesById = $expiry
            } else {
                $matchesById = @(Get-MtTest -Id $checkId -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq $checkId })
            }
            $known = if ($matchesById.Count -eq 1) { $matchesById[0] }
            $isV8 = $known.Benchmark.Version -eq '8.0.0'
            $expected = if ($isV8 -and $checkId -eq 'CIS.M365.5.2.2.1') { 'Test-MtCisMfaStrengthForEveryUser' }
            elseif ($isV8 -and $checkId -eq 'CIS.M365.5.2.2.2') { 'Test-MtCisPhishingResistantMfaForEveryUser' }
            else { $v7[$checkId] }
            $missing = if (-not $known) {
                if ($checkId -eq 'CIS.M365.7.2.9') { 'the guest access expiration check could not be uniquely identified' }
                elseif ($matchesById.Count -gt 1) { 'more than one definition has this ID' }
                else { "the installed Maester ($version) does not have it" }
            } elseif ($v7.ContainsKey($checkId) -and (
                    -not $known.IsValid -or $known.Benchmark.Version -notin '7.0.0', '8.0.0' -or $known.FunctionName -ne $expected -or
                    $known.Benchmark.Framework -ne 'cis-m365' -or $known.Benchmark.Requirement -ne $checkId.Substring(9))) {
                $mappingUnknown = $true
                'the CIS benchmark, requirement or function does not match a supported definition. No result was used'
            } elseif ($isV8 -and $checkId -eq 'CIS.M365.5.2.2.2') {
                $checkId = 'ASD.ISM-1504'
                $asd = @(Get-MtTest -Id $checkId -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq $checkId })
                if ($asd.Count -ne 1 -or -not $asd[0].IsValid -or $asd[0].FunctionName -ne 'Test-MtAsdMfaAllUsers') {
                    'the expected Australian MFA check could not be identified uniquely'
                }
            } elseif ($Parameter -and $known.PSObject.Properties['Parameters']) {
                $names = @($known.Parameters | ForEach-Object { [string]$_.Name })
                $absent = @($Parameter.Keys | Where-Object { [string]$_ -notin $names })
                if ($absent) { "in the installed Maester ($version) it takes no parameter $($absent -join ', ')" }
            }
            if ($checkId -eq 'ORCA.242' -and $maester.Version -lt [version]'3.1.0' -and
                -not (Get-Command -Name Get-AtpPolicyForO365 -ErrorAction SilentlyContinue)) {
                $missing = 'The Exchange command Get-AtpPolicyForO365 is missing. Check the service connection and roles, including Exchange roles for mailbox and policy commands. See Permissions in the pack README.'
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
            if ($v7.ContainsKey($known.Id)) {
                if ($isV8 -and $ReadingV8) { $Reading = $ReadingV8 }
                $Reading = 'CIS catalogue {0}. {1}' -f $known.Benchmark.Version, $Reading
            }
            if ($checkId -in 'CIS.M365.5.2.2.1', 'CIS.M365.5.2.2.6') {
                $direct = $true
                Get-MtNis2PolicyEvidence -HighRisk:($checkId -eq 'CIS.M365.5.2.2.6')
                continue
            }
            $run = @{ Id = $checkId }
            if ($Parameter) { $run.Parameter = $Parameter }
            # A check this version of Maester does not have: Invoke-MtTest writes an error and returns no row. The
            # error is caught under any error preference, so the test ends in error with the reason below.
            $exact = @()
            $row = $null
            $caught = $null
            $problem = $null
            $mtErrors = $null
            try {
                $rows = @(Invoke-MtTest @run -ErrorVariable mtErrors)
                $exact = @($rows | Where-Object { [string]$_.Id -eq $checkId })
                $results = @($exact | ForEach-Object { [string]$_.Result } | Sort-Object -Unique)
                if ($exact.Count -and $results.Count -eq 1) { $row = $exact[0] }
                elseif ($rows.Count) { $problem = "No consistent result for $checkId among $($rows.Count) rows." }
            } catch {
                $caught = $_
                $problem = [string]$_.Exception.Message
            }
            if (-not $row -and -not $problem -and $mtErrors) { $problem = [string]$mtErrors[0].Exception.Message }
            $result = if ($row) { [string]$row.Result } else { 'Error' }
            $errorText = if ($row -and $row.PSObject.Properties['ErrorRecord'] -and $row.ErrorRecord) { [string]$row.ErrorRecord } else { '' }
            $reason = if ($row -and $row.ReasonDetail) { [string]$row.ReasonDetail } elseif ($row) { $result } elseif ($problem) { "Invoke-MtTest did not return a result row: $problem" } else { 'Invoke-MtTest did not return a result row: this version of Maester may not have the check.' }
            $record = if ($row -and $row.PSObject.Properties['ErrorRecord'] -and $row.ErrorRecord) { $row.ErrorRecord } elseif ($caught) { $caught } elseif ($mtErrors) { $mtErrors } else { $null }
            $status = Get-MtNis2HttpStatus -ErrorRecord $record
            $denied = if ($status -gt 0) { $status -in 401, 403 } else { ("$reason $errorText") -match '\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|Access (is )?denied' }
            $missingCommand = -not $status -and (
                @($record | Where-Object { $_.Exception -is [System.Management.Automation.CommandNotFoundException] }).Count -or
                "$reason $errorText" -match "CommandNotFoundException|The term .Get-[^ ]+ (?:is not recognized|isn['’]t recognized)")
            if ($result -eq 'Error' -and $missingCommand) {
                $result = 'Skipped'
                $reason = "Check the service connection and roles, including Exchange roles for mailbox and policy commands. See Permissions in the pack README. $reason"
            }
            if ($result -eq 'Error' -and $denied) {
                [pscustomobject]@{
                    Id     = $checkId
                    Result = 'NotRun'
                    Line   = "The built-in check $checkId could not read what it needs, access was denied: $reason See Permissions in the pack README."
                    Body   = "Not run to a verdict, access was denied: $(Get-MtSafeMarkdown -Text $reason) See Permissions in the pack README."
                }
                continue
            }
            $text = if ($row -and $row.ResultDetail -and $row.ResultDetail.TestResult) { [string]$row.ResultDetail.TestResult } else { '' }
            $text = ($text -replace '%TestResult%', '').Trim()
            if ($checkId -eq 'CIS.M365.8.6.1') {
                # Keep only known settings and statuses. The rc04 table repeats the mailbox in Expected.
                $expectedColumn = $text -cmatch '(?m)^\| Setting \| Value \| Expected \| Status \|\r?$'
                $switches = 'AllowSecurityEndUserReporting(?: \(Teams Global messaging policy\))?|EnableReportToMicrosoft|' +
                    'ReportChatMessage(?:ToCustomizedAddress)?Enabled|Report(?:Junk|NotJunk|Phish)ToCustomizedAddress'
                # Maester 3.0.0 can insert literal pipes and line breaks in address values.
                $table = foreach ($line in ($text -replace '(?<!\|)\r?\n(?!\| )', ' ' -split '\r?\n')) {
                    if ($line -cmatch '^\| (?:Policy|Setting) \| Value \| (?:Expected \| )?Status \|$' -or
                        $line -cmatch '^\|(?: --- \|){3,4}$' -or
                        $line -cmatch "^\| (?:$switches) \| (?:True|False|Not set|) \| (?:(?:True|False) \| )?(?:✅ Pass|❌ Fail) \|$") {
                        $line
                    } elseif ($line -cmatch '^\| (Report(?:Junk|NotJunk|Phish|ChatMessage)Addresses) \| (.*) \| (✅ Pass|❌ Fail|Information) \|$') {
                        $setting, $values, $state = $Matches[1], $Matches[2], $Matches[3]
                        $cells = if ($expectedColumn) { $values -split ' \| ', 2 } else { $values }
                        $safe = foreach ($cell in $cells) {
                            if ($cell -cin 'NULL', 'Not set', 'One reporting mailbox') { $cell }
                            else { (@('address set') * [math]::Max(1, $cell.Split('@').Count - 1)) -join ', ' }
                        }
                        "| $setting | $($safe -join ' | ') | $state |"
                    }
                }
                $text = $table -join "`n"
            }
            if ($checkId -eq 'CIS.M365.5.2.2.5' -and $result -eq 'Failed') {
                $text = 'Targeting all users alone does not count as explicitly including the required directory roles.' + "`n`n$text"
            }
            if ($row -and @($exact | Where-Object { @($_.Diagnostics) -clike 'ERROR: *' }).Count -gt 0) {
                $notice = 'The check reported ERROR: in Diagnostics. Review its output.'
                if ($result -eq 'Passed') { $result = 'Error'; $reason = $notice }
                elseif ($result -eq 'Failed') { $text = "$notice`n`n$text" }
            }
            if ($checkId -eq 'CIS.M365.8.6.1' -and $isV8 -and $result -eq 'Passed') {
                $LocalCheck = Get-MtNis2OutlookEvidence
            }
            [pscustomobject]@{
                Id     = $checkId
                Result = $result
                # One sentence for a skip reason or an error message.
                Line   = if ($result -in $verdicts) { "The built-in check $($checkId): $result." } elseif ($result -eq 'Error') { "The built-in check $checkId ended in error: $reason" } else { "The built-in check $checkId did not reach a verdict ($result): $reason" }
                # What the result text shows for the check: an error message is escaped, a skip reason keeps Maester's links.
                Body   = if ($result -in $verdicts) { $text } elseif ($result -eq 'Error') { "Ended in error: $(Get-MtSafeMarkdown -Text $reason)" } else { "Did not reach a verdict ($result): $reason" }
            }
        })

    if ($LocalCheck) {
        $checks += [pscustomobject]@{
            Id     = $LocalCheck.Id
            Result = $LocalCheck.Result
            Line   = "$($LocalCheck.Id) ($($LocalCheck.Result)). $($LocalCheck.Body)"
            Body   = $LocalCheck.Body
        }
    }

    $failed = @($checks | Where-Object { $_.Result -eq 'Failed' }).Count -gt 0
    $errored = @($checks | Where-Object { $_.Result -eq 'Error' }).Count -gt 0
    $open = @($checks | Where-Object { $_.Result -notin $verdicts -and $_.Result -ne 'Error' }).Count -gt 0
    $investigate = @($checks | Where-Object { $_.Result -eq 'Investigate' }).Count -gt 0

    if (-not $failed -and $errored) { throw (@($checks | ForEach-Object { $_.Line }) -join ' ') }
    if (-not $failed -and $open -and -not ($mappingUnknown -and $investigate)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (@($checks | ForEach-Object { $_.Line }) -join ' ')
        return $null
    }

    # A reading says what a pass supports; when the run is not a pass, the text says so before the results.
    $lead = if ($failed -or $investigate) { "$Reading $scope This run is not a pass: read the check results below." } else { "$Reading $scope" }

    if ($direct) {
        $text = "$lead`n`n$($checks[0].Body)"
    } elseif ($checks.Count -eq 1) {
        $text = "Built-in check **$($checks[0].Id)**: $($checks[0].Result). $lead`n`n$($checks[0].Body)"
    } else {
        $summary = @($checks | ForEach-Object { "**$($_.Id)** $($_.Result)" }) -join ', '
        $sections = @($checks | ForEach-Object { "#### $($_.Id)`n`n$($_.Body)" }) -join "`n`n"
        $label = if ($LocalCheck) { 'Checks:' } else { 'Built-in checks:' }
        $text = "$label $summary. $lead`n`n$sections"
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
