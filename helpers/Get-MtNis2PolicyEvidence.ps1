function Get-MtNis2PolicyEvidence {
    <#
    .SYNOPSIS
    Checks a single enabled Conditional Access policy at a time for admin MFA or high user risk.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([switch] $HighRisk)

    try {
        $policies = @(Get-MtConditionalAccessPolicy -ErrorAction Stop)
    } catch {
        if ((Get-MtNis2HttpStatus -ErrorRecord $_) -notin 401, 403) { throw }
        $reason = 'Access to Conditional Access policies was denied. Check Policy.Read.All and the account role.'
        return [pscustomobject]@{ Result = 'Skipped'; Line = $reason }
    }

    # CIS v7 role templates, including Global Reader. No directory assignments are needed.
    $roles = [ordered]@{
        '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' = 'Application Administrator'
        'c4e39bd9-1100-46d3-8c65-fb160da0071f' = 'Authentication Administrator'
        'b0f54661-2d74-4c50-afa3-1ec803f12efe' = 'Billing Administrator'
        '158c047a-c907-4556-b7ef-446551a6b5f7' = 'Cloud Application Administrator'
        'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' = 'Conditional Access Administrator'
        '29232cdf-9323-42fd-ade2-1d097af3e4de' = 'Exchange Administrator'
        '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
        'f2ef992c-3afb-46b9-b7cf-a126ee74c451' = 'Global Reader'
        '729827e3-9c14-49f7-bb1b-9608f156bbb8' = 'Helpdesk Administrator'
        '966707d0-3269-4727-9be2-8c3a10f19b9d' = 'Password Administrator'
        '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' = 'Privileged Authentication Administrator'
        'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'
        '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
        'f28a1f50-f6e7-4571-818b-6a12f2af6b6c' = 'SharePoint Administrator'
        'fe930be7-5e62-47db-91af-98c3a49a38b1' = 'User Administrator'
    }
    $sync = @('d29b2b05-8046-44ba-8758-1e26182fcf32', 'a92aed5d-d78a-4d16-b381-09adb37eb3b0')
    $unreadable = @()
    $rows = [System.Collections.Generic.List[string]]::new()
    $verdict = 'Failed'
    foreach ($policy in $policies) {
        $name = Get-MtSafeMarkdown -Text $policy.displayName
        if ([string]::IsNullOrWhiteSpace($name)) { $name = Get-MtSafeMarkdown -Text $policy.id }
        if ([string]::IsNullOrWhiteSpace($name)) { $name = 'Unnamed policy' }
        $c = $policy.conditions
        $active = $policy.state -notin 'disabled', 'enabledForReportingButNotEnforced'
        if ($active -and (-not $c -or $policy.state -ne 'enabled' -or
                @($c.userRiskLevels | Where-Object { $null -ne $_ -and $_ -isnot [string] }).Count)) {
            $unreadable += $name
            continue
        }

        $problems = @()
        if (-not $active) { $problems += 'Policy not enabled' }
        if ($c.applications.includeApplications -notcontains 'All') { $problems += 'Not all cloud apps included' }
        $excludedRoles = @(foreach ($id in $c.users.excludeRoles) {
                if ($id -and $id -notin $sync) {
                    if ($roles[$id]) { $roles[$id] } else { Get-MtSafeMarkdown -Text $id }
                }
            })
        if ($excludedRoles) { $problems += 'Excluded roles — ' + ($excludedRoles -join ', ') }
        $platforms = @($c.platforms.includePlatforms | Where-Object { $_ })
        $locations = @($c.locations.includeLocations | Where-Object { $_ })
        $clients = @($c.clientAppTypes | Where-Object { $_ })
        if (($platforms.Count -and $platforms -notcontains 'all') -or $c.platforms.excludePlatforms) { $problems += 'Limited platforms' }
        if (($locations.Count -and $locations -notcontains 'All') -or $c.locations.excludeLocations) { $problems += 'Limited locations' }
        if ($clients.Count -and $clients -notcontains 'all') { $problems += 'Limited client types' }
        if ($c.devices.deviceFilter.rule) { $problems += 'Device filter' }
        if ($c.signInRiskLevels) { $problems += 'Sign-in risk condition' }
        if ($c.insiderRiskLevels) { $problems += 'Insider risk condition' }
        if ($c.authenticationFlows.transferMethods) { $problems += 'Limited authentication flows' }

        $grant = $policy.grantControls
        $controls = @($grant.builtInControls | Where-Object { $_ })
        $strength = $grant.authenticationStrength.id
        if ($null -ne $strength -and ($strength -isnot [string] -or [string]::IsNullOrWhiteSpace($strength))) {
            if (-not $problems) { $unreadable += $name }
            $problems += 'Unreadable strength identifier'
        }
        $mfa = $controls -contains 'mfa' -or $strength
        if (($HighRisk -and -not $c.userRiskLevels) -or (-not $HighRisk -and -not $mfa)) { continue }
        $other = @($grant.termsOfUse | Where-Object { $_ }) + @($grant.customAuthenticationFactors | Where-Object { $_ })
        if ($controls -contains 'block') { $problems += 'Access blocked' }
        if (($HighRisk -or ($controls.Count + [int][bool]$strength + $other.Count) -gt 1) -and $grant.operator -ne 'AND') {
            $problems += 'Grants must use AND'
        }
        $all = $c.users.includeUsers -contains 'All'
        $excluded = @($c.applications.excludeApplications | Where-Object { $_ }).Count

        if ($HighRisk) {
            $frequency = $policy.sessionControls.signInFrequency
            if (-not $all) { $problems += 'Not all users included' }
            if ($c.userRiskLevels -notcontains 'high') { $problems += 'High user risk missing' }
            if ($frequency.isEnabled -isnot [bool] -or -not $frequency.isEnabled) { $problems += 'Sign-in frequency not enabled' }
            if ($frequency.frequencyInterval -ne 'everyTime') { $problems += 'Sign-in frequency must be every time' }
            $change = $controls -contains 'passwordChange'
            $remediate = $controls -contains 'riskRemediation'
            $unknown = $controls -contains 'unknownFutureValue'
            if (-not $unknown) {
                if ($remediate) {
                    if ($change -or $controls -contains 'mfa') { $problems += 'riskRemediation combined with passwordChange or mfa' }
                    if ($strength -notmatch '^00000000-0000-0000-0000-00000000000[234]$') { $problems += 'Built-in MFA strength required' }
                } else {
                    if (-not $change) { $problems += 'Neither password change nor risk remediation required' }
                    if (-not $mfa) { $problems += 'MFA or authentication strength missing' }
                }
            }
            $filter = $c.applications.applicationFilter
            $filtered = $filter.mode -eq 'exclude' -and $filter.rule
            if (-not $problems -and ($unknown -or $excluded -or $filtered)) { $verdict = 'Investigate' }
            if ($unknown) { $problems += 'Check the unresolved grant (unknownFutureValue)' }
            if ($excluded) { $problems += 'Review excluded applications' }
            if ($filtered) { $problems += 'Review the application exclusion filter' }
            $path = if ($remediate) { 'risk remediation with a built-in strength' } else { 'explicit password change with MFA or a strength' }
        } else {
            if ($c.userRiskLevels) { $problems += 'User risk condition' }
            if ($excluded) { $problems += 'Excluded applications' }
            if (-not $all) {
                $missing = @($roles.Keys | Where-Object { $c.users.includeRoles -notcontains $_ } | ForEach-Object { $roles[$_] })
                if ($missing) { $problems += 'Missing roles — ' + ($missing -join ', ') }
            }
            $path = if ($all) { 'all users' } else { 'all 15 roles explicitly targeted' }
        }

        if (-not $problems) {
            return [pscustomobject]@{ Result = 'Passed'; Body = 'Selected policy **{0}** — {1}.' -f $name, $path }
        }
        $state = Get-MtSafeMarkdown -Text $policy.state
        $rows.Add("| $name | $state | $($problems -join '. ') |")
    }
    if ($unreadable) { throw ('Unreadable Conditional Access policy data for ' + ($unreadable -join ', ')) }
    $body = if ($rows.Count) {
        '| Policy | State | Reasons |' + "`n| --- | --- | --- |`n" + ($rows -join "`n")
    } elseif ($HighRisk) {
        'No candidate policy has a user risk condition.'
    } else {
        'No candidate policy requires MFA or an authentication strength.'
    }
    [pscustomobject]@{ Result = $verdict; Body = $body }
}
