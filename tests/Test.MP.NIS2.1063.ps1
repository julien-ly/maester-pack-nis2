function Test-MtNis2AwarenessRecurring {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for points 8.1.2(a) and 10.1.2(a) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Points 8.1.2(a) and 10.1.2(a) ask the relevant entities to offer an awareness raising programme that is
    scheduled over time, so that the activities are repeated and cover new employees (8.1.2(a)) and put in place
    mechanisms to ensure that all employees, direct suppliers and service providers, wherever applicable, understand
    and follow the standard cyber hygiene practices that the relevant entities apply pursuant to point 8.1
    (10.1.2(a)). The test passes on either of two readings. A simulation automation counts when its status is
    running and the interval from its latest successful run to the next scheduled run fits the declared period.
    A campaign launched in that period must be in progress or completed, include everyone and have an empty
    address book exclusion. The training campaigns exist only in Microsoft
    Graph beta: when they cannot be read, the test decides on the automations alone, and asks for investigation when
    none counts. It fails when no automation and no campaign counts. It reads that a campaign was assigned to all
    users, not that every user completed it. Attack simulation training completed a successful simulation run within the
    period that the entity declares, with its next run within the same period, or assigned a training campaign to
    all its users in that period. Who an automation reaches, which users completed a training, whether new employees
    are covered, what users learn, and awareness activities outside Microsoft Defender for Office 365 are not read.
    Point 8.1.2(a) asks for an awareness programme scheduled over time, repeated, that covers new employees, and
    point 10.1.2(a) for mechanisms that make everyone understand and follow the cyber hygiene practices. The test
    reads a recurring simulation automation or a campaign for all users: reading that setting as the programme and
    the mechanisms is ours, and it does not show that new employees are reached or that anyone follows the
    practices.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1063',
        Title = 'Attack simulation training completed a successful simulation run, or assigned a training campaign to all users, within the number of days the entity sets (8.1.2(a), 10.1.2(a))',
        Product = 'defender',
        Feature = 'anti-phishing',
        Area = 'email-protection',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1566',
        Control = ('eu-2024-2690:8.1.2(a)', 'eu-2024-2690-part2:10.1.2(a)'),
        Service = 'Graph',
        License = 'THREAT_INTELLIGENCE',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days within which the entity's awareness programme repeats its activities.
        [MaesterParameter(Setting = 'Nis2.AwarenessIntervalDays')]
        [ValidateRange(1, 730)]
        [int] $AwarenessIntervalDays
    )

    if (-not $PSBoundParameters.ContainsKey('AwarenessIntervalDays')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.AwarenessIntervalDays is not set. Declare the number of days within which your awareness programme repeats its activities, from 1 to 730, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.AwarenessIntervalDays": 30 } }` with your own number of days in place of 30. The Regulation sets no value, so the pack has no default.'
        return $null
    }

    $period = if ($AwarenessIntervalDays -eq 1) { 'day' } else { "$AwarenessIntervalDays days" }
    $denied = 'Reading Attack simulation training requires the Microsoft Graph permission AttackSimulation.Read.All. Connect-Maester does not request it. For delegated access, consent once for the app Maester uses, for example with `Connect-MgGraph -Scopes ((Get-MtGraphScope) + ''AttackSimulation.Read.All'')`. For app-only access, grant the permission to the app.'
    try {
        $automations = @(Invoke-MtGraphRequest -RelativeUri 'security/attackSimulation/simulationAutomations' -Select 'id', 'displayName', 'status', 'nextRunDateTime')
    } catch {
        if ((Get-MtNis2HttpStatus -ErrorRecord $_) -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $denied }
        else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    # Training campaigns exist in Microsoft Graph beta only: when they cannot be read, the automations decide alone.
    $campaigns = $null
    try {
        $campaigns = @(Invoke-MtGraphRequest -RelativeUri 'security/attackSimulation/trainingCampaigns' -ApiVersion beta)
    } catch {
        $code = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($code -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $denied; return $null }
        if ($code -notin 400, 404) { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_; return $null }
        $campaigns = $null
    }

    $now = (Get-Date).ToUniversalTime()
    $since = $now.AddDays(-$AwarenessIntervalDays)
    $rows = [System.Collections.Generic.List[object]]::new()
    $unknownRuns = 0
    foreach ($a in $automations) {
        $last = $null
        $runsRead = $false
        $next = ConvertTo-MtNis2UtcDate -Value $a.nextRunDateTime
        if ($a.status -eq 'running' -and $next -gt $now) {
            if (-not $a.id) { $unknownRuns++ }
            else {
                try {
                    $runs = @(Invoke-MtGraphRequest -RelativeUri "security/attackSimulation/simulationAutomations/$([uri]::EscapeDataString([string]$a.id))/runs" -ErrorAction Stop)
                } catch {
                    if ((Get-MtNis2HttpStatus -ErrorRecord $_) -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $denied }
                    else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
                    return $null
                }
                $runsRead = $true
                foreach ($run in $runs) {
                    if ($run.status -notin 'succeeded', 'failed', 'skipped', 'running') { $unknownRuns++; continue }
                    if ($run.status -ne 'succeeded') { continue }
                    $date = ConvertTo-MtNis2UtcDate -Value $run.startDateTime
                    if (-not $date) { $unknownRuns++; continue }
                    if ($date -le $now -and $date -gt $last) { $last = $date }
                }
            }
        }
        $ok = ($last -and $last -ge $since -and ($next - $last).TotalDays -le $AwarenessIntervalDays)
        $rows.Add([pscustomobject]@{ Kind = 'Simulation automation'; Name = [string]$a.displayName; Detail = "status $($a.status), last successful run $(if ($last) { $last.ToString('yyyy-MM-dd') } elseif (-not $runsRead) { 'not read' } else { 'none' }), next run $(if ($next) { $next.ToString('yyyy-MM-dd') } else { 'none' })"; Counts = $ok })
    }
    $unknownTargets = 0
    foreach ($c in @($campaigns)) {
        if (-not $c) { continue }
        $launch = ConvertTo-MtNis2UtcDate -Value $c.campaignSchedule.launchDateTime
        $status = [string]$c.campaignSchedule.status
        $candidate = ($launch -and $launch -ge $since -and $launch -le $now -and $status -in 'inProgress', 'completed')
        $targets = 'not read'
        $all = $false; $excluded = $false; $unknown = $false
        if ($candidate -and -not $c.id) { $unknown = $true; $unknownTargets++ }
        elseif ($candidate) {
            $read = @{}
            foreach ($t in 'includedAccountTarget', 'excludedAccountTarget') {
                try {
                    $read[$t] = Invoke-MtGraphRequest -RelativeUri "security/attackSimulation/trainingCampaigns/$([uri]::EscapeDataString([string]$c.id))/$t" -ApiVersion beta
                } catch {
                    $code = Get-MtNis2HttpStatus -ErrorRecord $_
                    if ($code -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $denied; return $null }
                    if ($code -ne 404) { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_; return $null }
                    $unknown = $true
                }
            }
            if ([string]$read['includedAccountTarget'].type -in '', 'unknown', 'unknownFutureValue') { $unknown = $true }
            $xt = $read['excludedAccountTarget']
            $xAddresses = if ($xt) { @($xt.accountTargetEmails | Where-Object { $_ }).Count } else { 0 }
            if (-not $unknown -and (-not $xt -or ([string]$xt.type -in '', 'unknown', 'unknownFutureValue' -and $xAddresses -eq 0))) { $unknown = $true }
            if (-not $unknown) {
                $all = [string]$read['includedAccountTarget'].type -eq 'includeAll'
                $excluded = $xAddresses -gt 0 -or [string]$xt.type -ne 'addressBook'
                $targets = if ($all -and -not $excluded) { 'all users' } elseif ($all) { 'all users with exclusions' } else { 'selected users' }
            } else {
                $unknownTargets++
                $targets = 'unknown targets'
            }
        }
        $ok = ($candidate -and -not $unknown -and $all -and -not $excluded)
        $rows.Add([pscustomobject]@{ Kind = 'Training campaign'; Name = [string]$c.displayName; Detail = "status $status, launch $(if ($launch) { $launch.ToString('yyyy-MM-dd') } else { 'none' }), $targets"; Counts = $ok })
    }

    $lead = "A pass supports points 8.1.2(a) and 10.1.2(a) for Attack simulation training: within the last $period, a simulation succeeded with its next run due within the declared interval, or a training campaign was assigned to all users. Systems and services outside this Microsoft 365 tenant are not read."
    $table = "| Kind | Name | Read | Counts |`n| --- | --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object { -not $_.Counts } | Select-Object -First 20)) { $table += "| $($r.Kind) | $(Get-MtSafeMarkdown -Text $r.Name) | $(Get-MtSafeMarkdown -Text $r.Detail) | $(if ($r.Counts) { 'Yes' } else { 'No' }) |`n" }
    if ($rows.Count -eq 0) { $table = '' }
    $counted = @($rows | Where-Object Counts)
    if ($counted.Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead`n`nWell done. $(Format-MtNis2Count -Count $counted.Count -Singular 'activity' -Plural 'activities') of Attack simulation training $(if ($counted.Count -eq 1) { 'counts' } else { 'count' }) within the last $period (20 at most below).`n`n$table"
        return $true
    }
    if ($unknownRuns -or $unknownTargets) {
        Add-MtTestResultDetail -Result "$lead`n`nRun history or campaign targets could not be verified. Check AttackSimulation.Read.All and the service response.`n`n$table" -Investigate
        return $null
    }
    if ($null -eq $campaigns) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nNo simulation automation counts, and the training campaigns, which only Microsoft Graph beta gives, could not be read.`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nNo automation shows a successful run and a scheduled run within the declared interval, and no training campaign was assigned to all users and launched in that period$(if ($rows.Count) { ' (20 at most below)' }).`n`n$table"
    return $false
}
