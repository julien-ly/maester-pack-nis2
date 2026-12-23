function Test-MtNis2RetentionPeriods {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for points 1.1.1(h) and 12.2.2(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Points 1.1.1(h) and 12.2.2(b) ask the relevant entities to set out in their policy on the security of network
    and information systems the documentation to keep and the duration of its retention (1.1.1(h)) and lay down
    rules for the safe use, safe storage, safe transport and irretrievable deletion and destruction of the assets
    (12.2.2(b)). The entity declares in Nis2.RetentionPeriods the locations that its documentation policy covers and
    the minimum number of days it sets for each. For each location, the test looks for a retention policy that is
    enabled, enforced and distributed, applies to the whole location with no exception, and has a rule without a
    query (ContentMatchQuery) that keeps content, alone or before deleting it, for at least that number of days or
    without limit. It fails when no policy does so. It asks for investigation when the only candidates apply to part
    of the location, through specific locations, exceptions, adaptive scopes, a rule with a query, or, for Microsoft
    365 groups, Applications that do not name both Exchange and SharePoint (empty Applications is the default, which
    Microsoft documents as both), which the test cannot compare with the documentation the entity means, or when
    their distribution has not succeeded. It also reports whether a rule deletes content at the end of its period. A
    location declared twice skips the test; a value that the setting's pattern refuses ends the test in error before
    it runs. Rules that publish or apply retention labels are not read. For the locations that the entity declares,
    a Microsoft Purview retention policy keeps the whole content of each location at least as long as the entity
    sets. Which documents the entity counts as documentation, retention labels, and content outside Microsoft 365
    are not read. Point 1.1.1(h) asks the policy to set which documentation is kept and for how long, and point
    12.2.2(b) to lay down rules for storage and irretrievable deletion. The test reads that Microsoft Purview
    applies a period to whole locations: reading that setting as the application of the entity's periods is ours,
    and the deletion column is reported, not judged.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1061',
        Title = 'Microsoft Purview retention policies keep each location the entity names for at least the period it sets (1.1.1(h), 12.2.2(b))',
        Product = 'purview',
        Feature = 'data-lifecycle',
        Area = 'data-protection',
        ResourceType = 'Policy',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1485',
        Control = ('eu-2024-2690-part2:1.1.1(h)', 'eu-2024-2690:12.2.2(b)'),
        Service = 'SecurityCompliance',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Minimum number of days that the entity's documentation policy sets for each location, as Location=Days, the location among Exchange, SharePoint, OneDrive, Microsoft365Groups, TeamsChats and TeamsChannels, and the days from 1 to 36500.
        [MaesterParameter(Setting = 'Nis2.RetentionPeriods')]
        [ValidatePattern('^(Exchange|SharePoint|OneDrive|Microsoft365Groups|TeamsChats|TeamsChannels)=[0-9]{1,5}$')]
        [string[]] $RetentionPeriods
    )

    if (-not $PSBoundParameters.ContainsKey('RetentionPeriods') -or @($RetentionPeriods).Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.RetentionPeriods is not set. Declare, for each location your documentation policy covers, the minimum number of days it sets, among Exchange, SharePoint, OneDrive, Microsoft365Groups, TeamsChats and TeamsChannels, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.RetentionPeriods": [ "Exchange=2555", "SharePoint=3650" ] } }` with your own periods. The Regulation sets no period, so the pack has no default.'
        return $null
    }

    $map = [ordered]@{ Exchange = 'ExchangeLocation'; SharePoint = 'SharePointLocation'; OneDrive = 'OneDriveLocation'; Microsoft365Groups = 'ModernGroupLocation'; TeamsChats = 'TeamsChatLocation'; TeamsChannels = 'TeamsChannelLocation' }
    # Each value is Location=Days; the parameter's ValidatePattern has already checked the form.
    $pairs = @($RetentionPeriods | ForEach-Object { $k, $v = ([string]$_).Split('=', 2); [pscustomobject]@{ Name = $k; Value = $v } })
    $wanted = [ordered]@{}
    foreach ($p in $pairs) {
        $key = @($map.Keys | Where-Object { $_ -eq $p.Name })
        $days = 0
        if ($key.Count -ne 1 -or -not [int]::TryParse([string]$p.Value, [ref]$days) -or $days -lt 1 -or $days -gt 36500) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Nis2.RetentionPeriods: '$($p.Name)' must be one of $($map.Keys -join ', '), with a whole number of days from 1 to 36500."
            return $null
        }
        if ($wanted.Contains($key[0])) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Nis2.RetentionPeriods: '$($key[0])' is declared twice; declare each location once."
            return $null
        }
        $wanted[$key[0]] = $days
    }
    if ($wanted.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.RetentionPeriods names no location.'
        return $null
    }
    try {
        $policies = @(Get-RetentionCompliancePolicy -DistributionDetail -ErrorAction Stop)
        $rules = @{}
        foreach ($p in $policies) { $rules[[string]$p.Guid] = @(Get-RetentionComplianceRule -Policy ([string]$p.Guid) -ErrorAction Stop | Where-Object { -not $_.PublishComplianceTag -and -not $_.ApplyComplianceTag }) }
    } catch {
        $code = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($_.Exception -is [System.Management.Automation.CommandNotFoundException] -or [string]$_ -match 'is not recognized') {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'The retention cmdlets of Security & Compliance PowerShell are not available to this session: give the account or the app a role that reads retention, such as View-Only Retention Management.'
        } elseif ($code -in 401, 403 -or (-not $code -and [string]$_ -match 'access (is )?denied|not authorized|unauthori[sz]ed|forbidden|\b(401|403)\b')) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading retention was refused: give the account or the app a role that reads retention, such as View-Only Retention Management; an app gets it through a role group.'
        } else {
            Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_
        }
        return $null
    }

    $rows = foreach ($loc in $wanted.Keys) {
        $days = $wanted[$loc]
        $prop = $map[$loc]
        $full = @(); $part = @(); $deletes = $false
        foreach ($p in $policies) {
            $targets = @($p.$prop | Where-Object { $_ })
            $adaptive = @($p.AdaptiveScopeLocation | Where-Object { $_ }).Count -gt 0
            if (-not $adaptive -and $targets.Count -eq 0) { continue }
            if (-not $p.Enabled -or [string]$p.Mode -ne 'Enforce') { continue }
            $keeps = @($rules[[string]$p.Guid] | Where-Object {
                    [string]$_.RetentionComplianceAction -in 'Keep', 'KeepAndDelete' -and
                    ([string]$_.RetentionDuration -eq 'Unlimited' -or ([string]$_.RetentionDuration -match '^\d+$' -and [int]$_.RetentionDuration -ge $days)) })
            if ($keeps.Count -eq 0) { continue }
            if (@($keeps | Where-Object { [string]$_.RetentionComplianceAction -eq 'KeepAndDelete' }).Count -gt 0) { $deletes = $true }
            # A rule with a query keeps only the content that matches it.
            $whole = @($keeps | Where-Object { -not [string]$_.ContentMatchQuery -and -not @($_.ExcludedItemClasses | Where-Object { $_ }).Count }).Count -gt 0
            # For Microsoft 365 groups, the policy covers the mailbox and the site of the group only when Applications names both;
            # an empty Applications is the default, which Learn documents as Exchange and SharePoint.
            $apps = [string](@($p.Applications | Where-Object { $_ }) -join ',')
            $bothApps = $loc -ne 'Microsoft365Groups' -or -not $apps -or ($apps -match '(?i)\bExchange\b' -and $apps -match '(?i)\bSharePoint\b')
            $all = @($targets | Where-Object { [string]$_.Name -eq 'All' -or [string]$_ -eq 'All' }).Count -gt 0
            $except = @($p."$($prop)Exception" | Where-Object { $_ }).Count -gt 0
            if ($all -and -not $except -and -not $adaptive -and $whole -and $bothApps -and [string]$p.DistributionStatus -eq 'Success') { $full += [string]$p.Name } else { $part += [string]$p.Name }
        }
        $dayText = if ($days -eq 1) { '1 day' } else { "$days days" }
        $state = if ($full.Count -gt 0) { 'Yes' } elseif ($part.Count -gt 0) { 'Check: part of the location or of its content, or distribution not finished' } else { "No: kept less than $dayText, or not at all" }
        [pscustomobject]@{ Location = $loc; Days = $days; Policies = (@($full + $part) | Select-Object -First 3) -join ', '; Deletes = if ($deletes) { 'Yes' } else { 'No' }; State = $state }
    }
    $rows = @($rows)

    $lead = "A pass supports points 1.1.1(h) and 12.2.2(b) for the locations in Nis2.RetentionPeriods: a Microsoft Purview retention policy covers each declared location for the specified period. SharePoint excludes group-connected sites. Declare Microsoft365Groups for those sites. Systems and services outside this Microsoft 365 tenant are not read."
    $table = "| Location | Declared days | Policies | Deletes at the end | Result |`n| --- | --- | --- | --- | --- |`n"
    foreach ($r in $rows) { $table += "| $($r.Location) | $($r.Days) | $(Get-MtSafeMarkdown -Text $r.Policies) | $($r.Deletes) | $($r.State) |`n" }
    if (@($rows | Where-Object { $_.State -like 'No*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one declared location is not kept for its period.`n`n$table"
        return $false
    }
    if (@($rows | Where-Object { $_.State -like 'Check*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nAt least one declared location needs a check (Check below).`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nEvery declared location is kept for at least its period.`n`n$table"
    return $true
}
