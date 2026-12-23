function Test-MtNis2SecurityPolicyAcknowledged {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for points 1.1.1(f) and 10.1.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Points 1.1.1(f) and 10.1.1 ask the relevant entities to make sure that their policy on the security of network
    and information systems is communicated to and acknowledged by relevant employees and relevant interested
    external parties (1.1.1(f)) and ensure that their employees and direct suppliers and service providers, wherever
    applicable, understand and commit to their security responsibilities, as appropriate for the offered services
    and the job and in line with the relevant entities' policy on the security of network and information systems
    (10.1.1). The entity declares in Nis2.SecurityPolicyAgreementId the terms of use agreement that presents its
    policy on the security of network and information systems. The test reads the Conditional Access policies that
    grant access only with that agreement. It passes when one of them is enabled, applies to all users and all
    resources, has no condition that narrows it, such as platforms, locations, client apps, risk levels, a device
    filter or an application filter, and requires the agreement together with any other control, so that no other
    control can stand in for it; an exclusion is accepted only for the emergency access accounts and groups of Maester's
    EmergencyAccessAccounts setting, an account declared by its user principal name being resolved to its object ID
    (a name that matches no user, or a refused read of it, skips the test), and for the two directory
    synchronization role IDs recognized by Maester. Only a v1.0 policy can prove the requirement. Before a failure,
    the test checks Graph beta for additional enabled policies naming the agreement. These call for investigation.
    It also asks for investigation when the
    only policies that require it exclude other users, groups, roles or guests, narrow the sign-ins they apply to,
    or offer the agreement as one choice among other controls. The pass names the exclusions it admitted. It
    reports, without judging them, the number of users who accepted the agreement, whether users must accept it
    again and whether acceptances expire (termsExpiration), when the connection can read them. The test is skipped
    when the agreement is not found. Reading the agreement and its acceptances needs Agreement.Read.All and
    AgreementAcceptance.Read.All. Microsoft's pages for these two requests list no application permission, although
    its permissions reference lists both as application permissions; in the lab, an app that held both read the
    agreement and the list of its acceptances. Without them, delegated or app-only, the agreement and its
    acceptances are reported as not read, and the verdict comes from the policies alone. The users who sign in to
    the tenant, guests included, have to accept the agreement that the entity declares before reaching any resource,
    except emergency access accounts, groups and directory synchronization roles when the policy excludes
    them. What the agreement says, whether it presents the whole policy, and the employees, suppliers and service
    providers who never sign in to the tenant are not read. Point 1.1.1(f) asks that the policy be communicated to
    and acknowledged by relevant employees and interested external parties, and point 10.1.1 that employees,
    suppliers and service providers understand and commit to their security responsibilities. The test reads that
    Conditional Access makes acceptance of the agreement a condition of every sign-in: reading that acceptance as
    the acknowledgement and the commitment is ours, and it does not show that the people understand their
    responsibilities.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1062',
        Title = 'A Conditional Access policy requires users to accept the terms of use agreement that the entity names, with only the admitted exclusions (1.1.1(f), 10.1.1)',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'access-control',
        ResourceType = 'Policy',
        Severity = 'Medium',
        UserImpact = 'Medium',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Control = ('eu-2024-2690-part2:1.1.1(f)', 'eu-2024-2690-part2:10.1.1'),
        Service = 'Graph',
        License = 'AAD_PREMIUM',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Object ID of the Microsoft Entra terms of use agreement that presents the entity's policy on the security of network and information systems.
        [MaesterParameter(Setting = 'Nis2.SecurityPolicyAgreementId')]
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string] $SecurityPolicyAgreementId,

        # Maester's emergency access accounts, whose exclusion from the policy is accepted.
        [MaesterParameter(Setting = 'EmergencyAccessAccounts')]
        [object[]] $EmergencyAccessAccounts
    )

    if (-not $PSBoundParameters.ContainsKey('SecurityPolicyAgreementId')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.SecurityPolicyAgreementId is not set. Declare the object ID of the Microsoft Entra terms of use agreement that presents your policy on the security of network and information systems in maester-config.json, for example `{ "GlobalSettings": { "Nis2.SecurityPolicyAgreementId": "00000000-0000-0000-0000-000000000000" } }` with the object ID of your agreement, from Conditional Access, Terms of use, in the Microsoft Entra admin center. The test cannot guess which agreement presents the policy.'
        return $null
    }

    $agreementId = $SecurityPolicyAgreementId.ToLowerInvariant()
    $notes = @()

    # The agreement: not found is a reason to skip; access denied leaves the policies to decide.
    $agreement = $null
    try {
        $agreement = Invoke-MtGraphRequest -RelativeUri "identityGovernance/termsOfUse/agreements/$agreementId" -Select 'id', 'displayName', 'userReacceptRequiredFrequency', 'termsExpiration'
        if (-not $agreement) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Nis2.SecurityPolicyAgreementId: no terms of use agreement has the object ID $agreementId."
            return $null
        }
    } catch {
        $status = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($status -eq 404) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Nis2.SecurityPolicyAgreementId: no terms of use agreement has the object ID $agreementId."
            return $null
        }
        if ($status -in 401, 403) {
            $notes += 'The agreement could not be read (access denied): the result comes from the policies that name its ID.'
        } else {
            Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_
            return $null
        }
    }

    try {
        $v1Policies = @(Invoke-MtGraphRequest -RelativeUri 'identity/conditionalAccess/policies')
        $policies = @($v1Policies |
                Where-Object { @($_.grantControls.termsOfUse | ForEach-Object { ([string]$_).ToLowerInvariant() }) -contains $agreementId })
    } catch {
        $status = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($status -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the Conditional Access policies was refused: the test needs Policy.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    # Acceptances: read when the connection allows it, reported and not judged.
    $accepted = $null
    try {
        $acceptances = @(Invoke-MtGraphRequest -RelativeUri "identityGovernance/termsOfUse/agreements/$agreementId/acceptances" -Select 'userId', 'state')
        $accepted = @($acceptances | Where-Object { [string]$_.state -eq 'accepted' } | ForEach-Object { [string]$_.userId } | Select-Object -Unique).Count
    } catch {
        $notes += 'The acceptances could not be read with this connection.'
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
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "No user of this tenant has the user principal name $($unknownUpn -join ', '), declared in Maester's EmergencyAccessAccounts."
        return $null
    }
    $admitted = [System.Collections.Generic.List[string]]::new()

    $syncRoleIds = @('d29b2b05-8046-44ba-8758-1e26182fcf32', 'a92aed5d-d78a-4d16-b381-09adb37eb3b0')
    $rows = @(foreach ($p in $policies) {
            $users = $p.conditions.users
            $apps = $p.conditions.applications
            $grant = $p.grantControls
            $why = @()
            if (@($users.includeUsers) -notcontains 'All') { $why += 'not all users' }
            if (@($apps.includeApplications) -notcontains 'All' -or @($apps.excludeApplications | Where-Object { $_ }).Count -gt 0) { $why += 'not all resources' }
            $excludedUsers = @($users.excludeUsers | Where-Object { $_ -and ([string]$_).ToLowerInvariant() -notin $emergency })
            $excludedGroups = @($users.excludeGroups | Where-Object { $_ -and ([string]$_).ToLowerInvariant() -notin $emergency })
            $excludedRoles = @($users.excludeRoles | Where-Object { $_ -and ([string]$_).ToLowerInvariant() -notin $syncRoleIds })
            $keptUsers = @(@($users.excludeUsers) | Where-Object { $_ -and ([string]$_).ToLowerInvariant() -in $emergency }).Count
            $keptGroups = @(@($users.excludeGroups) | Where-Object { $_ -and ([string]$_).ToLowerInvariant() -in $emergency }).Count
            $sync = @($users.excludeRoles | Where-Object { $_ -and ([string]$_).ToLowerInvariant() -in $syncRoleIds }).Count -gt 0
            if ($excludedUsers.Count -gt 0 -or $excludedGroups.Count -gt 0 -or $excludedRoles.Count -gt 0) { $why += 'excludes users, groups or roles' }
            if ($users.excludeGuestsOrExternalUsers) { $why += 'excludes guests or external users' }
            $c = $p.conditions
            $platforms = $c.platforms -and (@($c.platforms.includePlatforms) -notcontains 'all' -or @($c.platforms.excludePlatforms | Where-Object { $_ }).Count -gt 0)
            $locations = $c.locations -and (@($c.locations.includeLocations) -notcontains 'All' -or @($c.locations.excludeLocations | Where-Object { $_ }).Count -gt 0)
            $clients = @($c.clientAppTypes | Where-Object { $_ }).Count -gt 0 -and @($c.clientAppTypes) -notcontains 'all'
            $risk = @(@($c.signInRiskLevels) + @($c.userRiskLevels) + @($c.servicePrincipalRiskLevels) | Where-Object { $_ }).Count -gt 0 -or [string]$c.insiderRiskLevels -notin '', 'none'
            $device = $c.devices -and [string]$c.devices.deviceFilter.rule
            $appFilter = $apps.applicationFilter -and [string]$apps.applicationFilter.rule
            $flows = $c.authenticationFlows -and [string]$c.authenticationFlows.transferMethods -notin '', 'none'
            if ($platforms -or $locations -or $clients -or $risk -or $device -or $flows -or $appFilter) { $why += 'a condition narrows it' }
            $controls = @($grant.builtInControls | Where-Object { $_ }).Count + @($grant.customAuthenticationFactors | Where-Object { $_ }).Count + @($grant.termsOfUse | Where-Object { $_ }).Count + $(if ($grant.authenticationStrength) { 1 } else { 0 })
            if ([string]$grant.operator -ne 'AND' -and $controls -gt 1) { $why += 'one choice among other controls' }
            $state = [string]$p.state
            [pscustomobject]@{
                Name  = [string]$p.displayName
                State = $state
                Why   = $why
                Full  = ($state -eq 'enabled' -and $why.Count -eq 0)
                KeptUsers = $keptUsers
                KeptGroups = $keptGroups
                Sync  = $sync
            }
        })

    $lead = "A pass supports points 1.1.1(f) and 10.1.1 for the people who sign in to the tenant: an enabled Conditional Access policy requires every user, except the admitted exclusions it names, on every resource, to accept the agreement in Nis2.SecurityPolicyAgreementId. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read."
    $name = if ($agreement) { [string]$agreement.displayName } else { $agreementId }
    $reaccept = if (-not $agreement) { 'not read' } elseif ([string]$agreement.userReacceptRequiredFrequency) { [string]$agreement.userReacceptRequiredFrequency } else { 'no' }
    $expiry = if (-not $agreement) { 'not read' } elseif ($agreement.termsExpiration -and [string]$agreement.termsExpiration.frequency) { "every $([string]$agreement.termsExpiration.frequency) from $(Get-MtSafeMarkdown -Text ([string]$agreement.termsExpiration.startDateTime))" } else { 'no' }
    $facts = "Agreement: $(Get-MtSafeMarkdown -Text $name). Users who accepted it: $(if ($null -eq $accepted) { 'not read' } else { $accepted }). Acceptance required again: $reaccept. Acceptances expire: $expiry."
    if ($notes) { $facts += ' ' + ($notes -join ' ') }
    $table = "| Policy | State | What keeps it from requiring the agreement of every user |`n| --- | --- | --- |`n"
    foreach ($r in $rows) { $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $($r.State) | $(if ($r.Why) { $r.Why -join ', ' } elseif ($r.State -ne 'enabled') { 'not enabled' } else { 'nothing' }) |`n" }

    if (@($rows | Where-Object { $_.Full }).Count -gt 0) {
        $best = @($rows | Where-Object { $_.Full } | Sort-Object { $_.KeptUsers + $_.KeptGroups + [int]$_.Sync })[0]
        $left = @()
        if ($best.KeptUsers -gt 0) { $left += "$(Format-MtNis2Count -Count $best.KeptUsers -Singular 'emergency access account' -Plural 'emergency access accounts') from Maester's configuration" }
        if ($best.KeptGroups -gt 0) { $left += "$(Format-MtNis2Count -Count $best.KeptGroups -Singular 'emergency access group' -Plural 'emergency access groups') from Maester's configuration" }
        if ($best.Sync) { $left += 'the excluded synchronization roles' }
        $scopeText = if ($left) { "every user except $($left -join ' and ')" } else { 'every user' }
        Add-MtTestResultDetail -Result "$lead`n`nWell done. An enabled policy requires the agreement of $scopeText, on every resource.`n`n$facts`n`n$table"
        return $true
    }
    if (@($rows | Where-Object { $_.State -eq 'enabled' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nThe enabled policies that require the agreement leave some users or sign-ins out (below).`n`n$facts`n`n$table" -Investigate
        return $null
    }
    # Microsoft Q&A reports that v1.0 can omit policies using preview settings. The API reference does not document this.
    try {
        $v1Ids = @($v1Policies | ForEach-Object { [string]$_.id })
        $beta = if ((Get-Command Get-MtConditionalAccessPolicy).Parameters.ContainsKey('StandaloneOnly')) {
            Get-MtConditionalAccessPolicy -StandaloneOnly -ErrorAction Stop
        } else {
            Get-MtConditionalAccessPolicy -ErrorAction Stop
        }
        $preview = @($beta | Where-Object {
                $_.state -eq 'enabled' -and $_.id -and $_.id -notin $v1Ids -and @($_.grantControls.termsOfUse) -contains $agreementId
            } | ForEach-Object { [string]$_.displayName })
    } catch {
        if ((Get-MtNis2HttpStatus -ErrorRecord $_) -in 401, 403) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the beta Conditional Access policies was refused. The test needs Policy.Read.All.'
        } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }
    if ($preview.Count) {
        $names = Get-MtSafeMarkdown -Text ($preview -join ', ')
        Add-MtTestResultDetail -Result "$lead This run needs investigation.`n`nAn enabled policy naming this agreement appears only in Graph beta. Check its scope and grant controls. Policies to review: $names.`n`n$facts" -Investigate
        return $null
    }
    $why = if ($rows.Count -eq 0) { 'No Conditional Access policy requires the agreement.' } else { "No enabled Conditional Access policy requires the agreement.`n`n$table" }
    Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`n$why`n`n$facts"
    return $false
}
