function Test-MtNis2AuthenticationStrengthByClass {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for points 11.6.2(a) and 11.7.2 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Points 11.6.2(a) and 11.7.2 ask the relevant entities to ensure that the strength of authentication is
    appropriate to the classification of the asset to be accessed. The entity declares in
    Nis2.AuthenticationStrengthByClass, for each class of assets, a target that stands for it, the application ID of
    an application or the object ID of a group, and the authentication strength that the class needs. The test first
    checks that each declared strength exists and resolves each target: a strength or a target that matches nothing
    in the tenant is skipped with the value named, and so is a target the test may not read. For a group, a policy
    counts when it includes the group, or all users, and does not exclude the group; it covers the group only when
    it includes all resources and excludes none, and a policy limited to some resources asks for investigation. For
    an application, a policy counts when it includes the application, or all applications, does not exclude it, and
    includes all users; a policy that targets only some users, or that excludes the Office365 or
    MicrosoftAdminPortals group of apps, which may contain the application, asks for investigation. The policy must
    be enabled and require an authentication strength; with the OR operator, only when the strength is its only
    grant control. A strength counts when every method combination it allows is allowed by the declared strength, so
    that a stricter strength, such as phishing-resistant multifactor authentication for multifactor authentication,
    also counts. A target passes when such a policy exists, and fails when none does. It asks for investigation when
    the only policy that would cover it is in report-only mode. The table names each target by the display name of
    its application or group. The policy may exclude the emergency users and groups in EmergencyAccessAccounts and
    the two directory synchronization roles. Other exclusions of users, groups, roles or guests, sign-in conditions
    and inclusion only through a parent group or an application suite call for investigation. The test does not
    enumerate the applications in a suite or evaluate session controls. If the declared strength restricts
    authenticators, a different strength with compatible methods needs investigation. Before failing a target, the
    test checks for additional enabled policies in Graph beta. Only a v1.0 policy can prove coverage. For each class of
    assets the entity declares, Conditional Access requires at least the specified strength subject to the
    admitted exclusions. The test does not assess asset classification, actual membership or access outside Entra ID.
    Points 11.6.2(a) and 11.7.2 ask that the strength of authentication be appropriate to the classification of the asset. The test reads the strength that
    Conditional Access requires for the targets the entity names: the classification and the mapping of targets to
    classes are the entity's, and reading a required strength as appropriate to the class is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1073',
        Title = 'Conditional Access requires, for each class of assets the entity declares, at least the authentication strength it sets (11.6.2(a), 11.7.2)',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'authentication',
        ResourceType = 'Policy',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'T1078.004',
        Control = ('eu-2024-2690:11.6.2(a)', 'eu-2024-2690:11.7.2'),
        Service = 'Graph',
        License = 'AAD_PREMIUM',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # For each class of assets, TargetId=AuthenticationStrengthId: the application ID or group object ID that stands for the class, and the authentication strength it needs.
        [MaesterParameter(Setting = 'Nis2.AuthenticationStrengthByClass')]
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}=[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string[]] $AuthenticationStrengthByClass,

        # Emergency access accounts and groups whose exclusion from the policy is accepted.
        [MaesterParameter(Setting = 'EmergencyAccessAccounts')]
        [object[]] $EmergencyAccessAccounts
    )

    if (-not $PSBoundParameters.ContainsKey('AuthenticationStrengthByClass') -or @($AuthenticationStrengthByClass).Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.AuthenticationStrengthByClass is not set. Declare, for each class of assets, the application ID or group object ID that stands for it and the authentication strength it needs, each as TargetId=AuthenticationStrengthId, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.AuthenticationStrengthByClass": [ "00000000-0000-0000-0000-000000000001=00000000-0000-0000-0000-000000000004" ] } }` with, for each class of assets, the application ID or group object ID that stands for it and the ID of the authentication strength it needs. The test cannot guess how the entity classifies its assets.'
        return $null
    }

    $targets = @(foreach ($e in $AuthenticationStrengthByClass) { $t, $strength = ([string]$e).ToLowerInvariant().Split('=', 2); [pscustomobject]@{ Target = $t; Strength = $strength; Kind = $null; Name = $null } })
    try {
        $strengths = @{}
        foreach ($sp in @(Invoke-MtGraphRequest -RelativeUri 'policies/authenticationStrengthPolicies')) { $strengths[([string]$sp.id).ToLowerInvariant()] = $sp }
        $v1Policies = @(Invoke-MtGraphRequest -RelativeUri 'identity/conditionalAccess/policies')
        $policies = @($v1Policies | Where-Object { [string]$_.state -in 'enabled', 'enabledForReportingButNotEnforced' -and $_.grantControls.authenticationStrength.id })
    } catch {
        $status = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($status -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading Conditional Access and the authentication strengths needs the Microsoft Graph permission Policy.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    # A declared strength that does not exist names nothing: the test is skipped and names each one.
    $missing = @($targets | ForEach-Object { $_.Strength } | Where-Object { -not $strengths.ContainsKey([string]$_) } | Select-Object -Unique)
    if ($missing.Count -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "No authentication strength of this tenant has the ID $($missing -join ', '), declared in Nis2.AuthenticationStrengthByClass."
        return $null
    }

    # Each target is resolved first: an application (by its application ID) or a group (by its object ID).
    foreach ($t in $targets) {
        try {
            $sp = @(Invoke-MtGraphRequest -RelativeUri 'servicePrincipals' -Filter "appId eq '$($t.Target)'" -Select 'displayName')
        } catch {
            if ((Get-MtNis2HttpStatus -ErrorRecord $_) -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The test could not read whether $($t.Target) is an application: this needs the Microsoft Graph permission Application.Read.All."; return $null }
            Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_; return $null
        }
        if ($sp.Count -gt 0) { $t.Kind = 'Application'; $t.Name = [string]$sp[0].displayName; continue }
        try {
            $g = Invoke-MtGraphRequest -RelativeUri "groups/$($t.Target)" -Select 'displayName'
            $t.Kind = 'Group'; $t.Name = [string]$g.displayName
        } catch {
            $status = Get-MtNis2HttpStatus -ErrorRecord $_
            if ($status -eq 404) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The target $($t.Target) in Nis2.AuthenticationStrengthByClass matches nothing in this tenant: no service principal has this application ID, and no group has this object ID."; return $null }
            if ($status -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The test could not read whether $($t.Target) is a group: this needs the Microsoft Graph permission GroupMember.Read.All."; return $null }
            Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_; return $null
        }
    }

    # Policies exclude object IDs: an emergency account declared by its user principal name is resolved to its ID.
    $denied = $false; $unknownUpn = @(); $transient = $null
    $emergency = @(foreach ($entry in @($EmergencyAccessAccounts | Where-Object { $_ })) {
            if ($entry.Id) { ([string]$entry.Id).ToLowerInvariant() }
            elseif ($entry.UserPrincipalName) {
                try {
                    $u = Invoke-MtGraphRequest -RelativeUri "users/$([uri]::EscapeDataString([string]$entry.UserPrincipalName))" -Select 'id'
                    if ($u.id) { ([string]$u.id).ToLowerInvariant() } else { $unknownUpn += [string]$entry.UserPrincipalName }
                } catch {
                    $status = Get-MtNis2HttpStatus -ErrorRecord $_
                    if ($status -in 401, 403) { $denied = $true }
                    elseif ($status -eq 404) { $unknownUpn += [string]$entry.UserPrincipalName }
                    else { $transient = $_ }
                }
            }
        })
    if ($transient) {
        Add-MtTestResultDetail -SkippedBecause Error -SkippedError $transient
        return $null
    }
    if ($denied) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Resolving an emergency access account declared by its user principal name was refused: the test needs User.Read.All.'
        return $null
    }
    if ($unknownUpn.Count -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'A user principal name in EmergencyAccessAccounts did not resolve to a user ID in this tenant.'
        return $null
    }
    $syncRoleIds = @('d29b2b05-8046-44ba-8758-1e26182fcf32', 'a92aed5d-d78a-4d16-b381-09adb37eb3b0')

    $rows = @(foreach ($t in $targets) {
            $declared = $strengths[$t.Strength]
            $best = $null; $bestRank = 0; $bestPart = $null
            $parentGroups = $null
            foreach ($p in $policies) {
                $apps = $p.conditions.applications; $users = $p.conditions.users
                $incApps = @($apps.includeApplications | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
                $excApps = @($apps.excludeApplications | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
                $incGroups = @($users.includeGroups | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
                $excGroups = @($users.excludeGroups | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
                $allUsers = 'all' -in @($users.includeUsers | ForEach-Object { ([string]$_).ToLowerInvariant() })
                # Coverage: 2 = the target is covered, 1 = covered in part only, with the reason in $part.
                $cover = 0; $part = $null
                if ($t.Kind -eq 'Group') {
                    if (($t.Target -in $incGroups -or $allUsers) -and $t.Target -notin $excGroups) {
                        # A group is covered on every resource only by a policy on all resources with none excluded.
                        if ('all' -in $incApps -and $excApps.Count -eq 0) { $cover = 2 } else { $cover = 1; $part = 'the policy covers only some resources for this group' }
                    } elseif ($incGroups.Count -and $t.Target -notin $excGroups) {
                        if ($null -eq $parentGroups) {
                            try {
                                $parentGroups = @(Invoke-MtGraphRequest -RelativeUri "groups/$($t.Target)/transitiveMemberOf" -Select 'id' | ForEach-Object { [string]$_.id })
                            } catch {
                                if ((Get-MtNis2HttpStatus -ErrorRecord $_) -notin 401, 403, 404) { throw }
                                $parentGroups = @('unread')
                            }
                        }
                        if ('unread' -in $parentGroups -or @($parentGroups | Where-Object { $_ -in $incGroups }).Count) {
                            $cover = 1; $part = 'the policy may cover the group through a parent group'
                        }
                    }
                } else {
                    if (($t.Target -in $incApps -or 'all' -in $incApps) -and $t.Target -notin $excApps) {
                        # An excluded group of apps may contain the target, and an exclusion prevails over an inclusion.
                        $suites = @($excApps | Where-Object { $_ -in 'office365', 'microsoftadminportals' })
                        if ($suites.Count -gt 0) { $cover = 1; $part = "the policy excludes $(($suites | ForEach-Object { if ($_ -eq 'office365') { 'Office365' } else { 'MicrosoftAdminPortals' } }) -join ' and '), which may contain this application" }
                        elseif ($allUsers) { $cover = 2 }
                        else { $cover = 1; $part = 'the policy covers only some users' }
                    } elseif ($t.Target -notin $excApps -and @($incApps | Where-Object { $_ -in 'office365', 'microsoftadminportals' }).Count) {
                        $cover = 1; $part = 'the application may be included in Office365 or MicrosoftAdminPortals'
                    }
                }
                if ($cover -eq 0) { continue }
                if ($cover -eq 2) {
                    $excludedUsers = @($users.excludeUsers | Where-Object { $_ -and ([string]$_).ToLowerInvariant() -notin $emergency })
                    $excludedGroups = @($users.excludeGroups | Where-Object { $_ -and ([string]$_).ToLowerInvariant() -notin $emergency })
                    $excludedRoles = @($users.excludeRoles | Where-Object { $_ -and ([string]$_).ToLowerInvariant() -notin $syncRoleIds })
                    $c = $p.conditions
                    $platforms = $c.platforms -and (@($c.platforms.includePlatforms) -notcontains 'all' -or @($c.platforms.excludePlatforms | Where-Object { $_ }).Count -gt 0)
                    $locations = $c.locations -and (@($c.locations.includeLocations) -notcontains 'All' -or @($c.locations.excludeLocations | Where-Object { $_ }).Count -gt 0)
                    $clients = @($c.clientAppTypes | Where-Object { $_ }).Count -gt 0 -and @($c.clientAppTypes) -notcontains 'all'
                    $risk = @(@($c.signInRiskLevels) + @($c.userRiskLevels) + @($c.servicePrincipalRiskLevels) | Where-Object { $_ }).Count -gt 0 -or [string]$c.insiderRiskLevels -notin '', 'none'
                    $device = $c.devices -and [string]$c.devices.deviceFilter.rule
                    $appFilter = $apps.applicationFilter -and [string]$apps.applicationFilter.rule
                    $flows = $c.authenticationFlows -and [string]$c.authenticationFlows.transferMethods -notin '', 'none'
                    if ($excludedUsers.Count -or $excludedGroups.Count -or $excludedRoles.Count -or $users.excludeGuestsOrExternalUsers) {
                        $cover = 1; $part = 'the policy excludes users, groups, roles or guests beyond the admitted exceptions'
                    } elseif ($platforms -or $locations -or $clients -or $risk -or $device -or $flows -or $appFilter) {
                        $cover = 1; $part = 'a condition limits the sign-ins covered'
                    }
                }
                # With the OR operator, the strength binds only when it is the policy's only control.
                $g = $p.grantControls
                if ([string]$g.operator -eq 'OR' -and @(@($g.builtInControls) + @($g.customAuthenticationFactors) + @($g.termsOfUse) | Where-Object { $_ }).Count -gt 0) { continue }
                $required = $strengths[([string]$g.authenticationStrength.id).ToLowerInvariant()]
                if (-not $required) { continue }
                # The policy's strength is at least the declared one when every combination it allows is allowed by the declared one.
                $strong = @($required.allowedCombinations | Where-Object { $_ -notin @($declared.allowedCombinations) }).Count -eq 0
                if (-not $strong) { continue }
                if ($cover -eq 2 -and [string]$required.id -ne [string]$declared.id -and
                    @($declared.combinationConfigurations | Where-Object { $_ }).Count) {
                    $cover = 1
                    $part = 'the declared strength restricts authenticators and the policy requires another strength'
                }
                $rank = if ([string]$p.state -eq 'enabled' -and $cover -eq 2) { 3 } elseif ([string]$p.state -eq 'enabled') { 2 } else { 1 }
                if ($rank -gt $bestRank) { $best = $p; $bestRank = $rank; $bestPart = $part }
                if ($rank -eq 3) { break }
            }
            $result = switch ($bestRank) {
                3 { "Yes: $($strengths[([string]$best.grantControls.authenticationStrength.id).ToLowerInvariant()].displayName)" }
                2 { "Check: $bestPart" }
                1 { 'Check: report-only policy' }
                default { 'No: no policy requires this strength' }
            }
            [pscustomobject]@{ Target = "$($t.Name) ($($t.Kind.ToLowerInvariant()))"; Strength = [string]$declared.displayName; Policy = if ($best) { [string]$best.displayName } else { '' }; Result = $result }
        })

    $missingPolicy = @($rows | Where-Object { $_.Result -like 'No:*' })
    if ($missingPolicy.Count) {
        # Microsoft Q&A reports that v1.0 can omit policies using preview settings. The API reference does not document this.
        try {
            $v1Ids = @($v1Policies | ForEach-Object { [string]$_.id })
            $beta = if ((Get-Command Get-MtConditionalAccessPolicy).Parameters.ContainsKey('StandaloneOnly')) {
                Get-MtConditionalAccessPolicy -StandaloneOnly -ErrorAction Stop
            } else {
                Get-MtConditionalAccessPolicy -ErrorAction Stop
            }
            $preview = @($beta | Where-Object {
                    $_.state -eq 'enabled' -and $_.id -and $_.id -notin $v1Ids -and [string]$_.grantControls.authenticationStrength.id
                } | ForEach-Object { [string]$_.displayName })
        } catch {
            if ((Get-MtNis2HttpStatus -ErrorRecord $_) -in 401, 403) {
                Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the beta Conditional Access policies was refused. The test needs Policy.Read.All.'
            } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
            return $null
        }
        if ($preview.Count) {
            foreach ($row in $missingPolicy) {
                $row.Policy = $preview -join ', '
                $row.Result = 'Check: enabled policy with an authentication strength visible only in Graph beta'
            }
        }
    }

    $lead = "A pass supports points 11.6.2(a) and 11.7.2 for the targets in Nis2.AuthenticationStrengthByClass: an enabled Conditional Access policy requires at least the declared authentication strength for each. It may exclude emergency accounts and groups declared in EmergencyAccessAccounts and the two directory synchronization roles. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read."
    $table = "| Target | Strength declared | Policy | Result |`n| --- | --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object { if ($_.Result -like 'No:*') { 0 } else { 1 } }, Result | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.Target) | $(Get-MtSafeMarkdown -Text $r.Strength) | $(Get-MtSafeMarkdown -Text $r.Policy) | $($r.Result) |`n" }
    if (@($rows | Where-Object { $_.Result -like 'No:*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one declared target lacks a policy that requires its strength (50 at most below).`n`n$table"
        return $false
    }
    if (@($rows | Where-Object { $_.Result -like 'Check*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nAt least one target needs a check of the policy scope or strength (Check below).`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. Each declared target is covered by an enabled policy that requires at least its strength.`n`n$table"
    return $true
}
