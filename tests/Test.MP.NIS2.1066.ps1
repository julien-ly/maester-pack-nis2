function Test-MtNis2ServiceProviderAccessTimeBound {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 6.7.2(h) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.7.2(h) asks the relevant entities to allow connections of service providers only after an authorisation
    request and for a set time period, such as the duration of a maintenance operation. The entity declares in
    Nis2.ServiceProviderGroupId the group whose membership gives its service providers their access. The test reads
    the users who are members of the group now, nested groups included, and, for each, how the membership is held. A
    membership counts as time-bound when Privileged Identity Management for groups shows it activated from an
    eligible assignment, or assigned with an end date, or when an access package that gives the group with the
    Member role was delivered to the user with an expiration. The test lists the access packages, then reads each
    one by its ID with its resource roles and scopes, as Microsoft documents it; a package that gives the group with
    the Owner role is not counted. It fails when a member holds the membership with none of these, as a permanent
    member. It asks for investigation when such a member may hold it through a nested group. It is skipped when the
    group has no member and no eligible member, when reading Privileged Identity Management for groups or the access
    packages is refused, with the missing permission named, and when either cannot be read for another reason, with
    the reason given. One answer is read otherwise: for a group that Privileged Identity Management does not manage,
    Microsoft Graph answers 400 with the message Resource type not supported for onboarding, and the test then reads
    the group as one without Privileged Identity Management, judged on its access packages alone; any other 400
    skips it. A dynamic group can be limited in time neither by Privileged Identity Management nor by an access
    package: its members are reported as holding it permanently. Eligible members, who must request activation, are
    reported. Whether a member requested the access is not read. A member who holds the group through a time-bound
    path and through another path is counted on the time-bound one: the test does not look for the second path.
    Access given outside the group, such as direct role or application assignments, is not read. The service
    providers who hold the group now hold it for a set time, through an activation, an end date or an expiring
    access package. Whether each request was approved, what the group gives access to, and service provider accounts
    outside the group are not read. Point 6.7.2(h) asks that service providers connect only after an authorisation
    request and for a set time period. The test reads that the group membership that gives their access ends:
    reading that bounded membership as an authorised, time-limited connection is ours, and an assignment with an end
    date set by an administrator shows a set period, not a request.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1066',
        Title = 'Every current member of the service provider group the entity names holds the membership for a set time (6.7.2(h))',
        Product = 'entra',
        Feature = 'identity-governance',
        Area = 'external-access',
        ResourceType = 'Group',
        Severity = 'Medium',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'T1199',
        Control = ('eu-2024-2690:6.7.2(h)'),
        Service = 'Graph',
        License = ('AAD_PREMIUM_P2', 'Entra_Identity_Governance'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Object ID of the Microsoft Entra group whose membership gives the entity's service providers their access.
        [MaesterParameter(Setting = 'Nis2.ServiceProviderGroupId', Kind = 'Entra.Group')]
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string] $ServiceProviderGroupId
    )

    if (-not $PSBoundParameters.ContainsKey('ServiceProviderGroupId')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.ServiceProviderGroupId is not set. Declare the object ID of the Microsoft Entra group whose membership gives your service providers their access in maester-config.json, for example `{ "GlobalSettings": { "Nis2.ServiceProviderGroupId": "00000000-0000-0000-0000-000000000000" } }` with the object ID of your group. The test cannot guess which accounts belong to service providers.'
        return $null
    }

    $groupId = $ServiceProviderGroupId.ToLowerInvariant()
    try {
        $group = $null
        try { $group = Invoke-MtGraphRequest -RelativeUri "groups/$groupId" -Select 'id', 'displayName' -DisableCache } catch {
            if ([string]$_ -notmatch '(?i)\b404\b|NotFound') { throw }
        }
        if (-not $group) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Nis2.ServiceProviderGroupId: no group has the object ID $groupId."
            return $null
        }
        $members = @(Invoke-MtGraphRequest -RelativeUri "groups/$groupId/transitiveMembers/microsoft.graph.user" -Select 'id', 'displayName', 'userPrincipalName' -QueryParameters @{ '$count' = 'true' })
        $direct = @(Invoke-MtGraphRequest -RelativeUri "groups/$groupId/members/microsoft.graph.user" -Select 'id' | ForEach-Object { [string]$_.id })
    } catch {
        $status = $null
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        if ($status -in 401, 403 -or [string]$_ -match '(?i)\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|privileges') { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the group and its members was refused: the test needs GroupMember.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    # Privileged Identity Management for groups: active memberships and eligible members. Unreadable: the test is skipped with the reason.
    $active = $null; $eligible = $null; $unmanaged = $false; $pimError = $null
    try {
        $active = @(Invoke-MtGraphRequest -RelativeUri 'identityGovernance/privilegedAccess/group/assignmentScheduleInstances' -Filter "groupId eq '$groupId'" -DisableCache | Where-Object { [string]$_.accessId -eq 'member' })
        $eligible = @(Invoke-MtGraphRequest -RelativeUri 'identityGovernance/privilegedAccess/group/eligibilityScheduleInstances' -Filter "groupId eq '$groupId'" -DisableCache | Where-Object { [string]$_.accessId -eq 'member' })
    } catch { $pimError = $_ }
    if ($pimError) {
        $text = "$pimError $($pimError.Exception.Message) $($pimError.ErrorDetails.Message)"
        if ($text -match '(?i)\b400\b|BadRequest' -and $text -match '(?i)Resource type not supported for onboarding') {
            # Seen in the lab: for a group that Privileged Identity Management does not manage, Microsoft Graph answers 400 with this
            # message. Only this answer is read as a group without Privileged Identity Management; any other error skips the test.
            $active = @(); $eligible = @(); $unmanaged = $true
        } elseif ($text -match '(?i)\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|PermissionScopeNotGranted') {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading Privileged Identity Management for groups was refused: the test needs PrivilegedAssignmentSchedule.Read.AzureADGroup and PrivilegedEligibilitySchedule.Read.AzureADGroup, which Connect-Maester does not ask for.'
            return $null
        } else {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The Privileged Identity Management assignments of the group could not be read: $(([string]$pimError.Exception.Message -split "`n")[0])"
            return $null
        }
    }
    # Access packages that give the group, and their delivered assignments with an expiration.
    $packaged = $null
    try {
        $packaged = @{}; $giving = 0
        # Learn documents the expansion of roles and scopes on one package read by ID: the list gives the IDs, each package is then read.
        foreach ($ref in @(Invoke-MtGraphRequest -RelativeUri 'identityGovernance/entitlementManagement/accessPackages' -Select 'id' -DisableCache)) {
            $p = Invoke-MtGraphRequest -RelativeUri "identityGovernance/entitlementManagement/accessPackages/$($ref.id)" -QueryParameters @{ '$expand' = 'resourceRoleScopes($expand=role,scope)' } -DisableCache
            # Only a scope on this group with the Member role gives the membership; Owner does not. Learn shows the role of a group
            # as originId Member_<group ID>, with the group ID as the originId of the scope.
            if (@($p.resourceRoleScopes | Where-Object { ([string]$_.scope.originId).ToLowerInvariant() -eq $groupId -and ([string]$_.role.originId).ToLowerInvariant() -eq "member_$groupId" }).Count -eq 0) { continue }
            $giving++
            foreach ($a in @(Invoke-MtGraphRequest -RelativeUri 'identityGovernance/entitlementManagement/assignments' -Filter "accessPackage/id eq '$($p.id)' and state eq 'delivered'" -QueryParameters @{ '$expand' = 'target' } -DisableCache)) {
                $exp = $a.schedule.expiration
                if ([string]$exp.type -in 'afterDateTime', 'afterDuration' -or $exp.endDateTime) { $packaged[[string]$a.target.objectId] = [string]$p.displayName }
            }
        }
    } catch {
        if ([string]$_ -match '(?i)\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|PermissionScopeNotGranted') {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the access packages of entitlement management was refused: the test needs EntitlementManagement.Read.All.'
            return $null
        }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The access packages of entitlement management could not be read: $(([string]$_.Exception.Message -split "`n")[0])"
        return $null
    }

    $eligibleCount = if ($null -ne $eligible) { @($eligible | ForEach-Object { [string]$_.principalId } | Select-Object -Unique).Count } else { 0 }
    if ($members.Count -eq 0 -and $eligibleCount -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'The group in Nis2.ServiceProviderGroupId has no member and no eligible member: there is no access to read.'
        return $null
    }

    $rows = @(foreach ($m in $members) {
            $id = [string]$m.id
            $how = $null; $unread = $false
            if ($null -ne $active) {
                foreach ($i in @($active | Where-Object { [string]$_.principalId -eq $id })) {
                    if ([string]$i.assignmentType -eq 'Activated') { $how = 'activated in Privileged Identity Management' }
                    elseif ($i.endDateTime -and -not $how) {
                        # Only an end date that is read and still to come limits the membership in time.
                        $end = ConvertTo-MtNis2UtcDate -Value $i.endDateTime
                        if ($end -and $end -gt [datetime]::UtcNow) { $how = "assigned until $($end.ToString('yyyy-MM-dd'))" } else { $unread = $true }
                    }
                }
            }
            if (-not $how -and $packaged -and $packaged.ContainsKey($id)) { $how = "access package $($packaged[$id]) with an expiration" }
            $state = if ($how) { 'Yes' }
            elseif ($unread) { 'Check: the end date of the assignment could not be read, or has passed' }
            elseif ($id -notin $direct) { 'Check: through a nested group' }
            else { 'No: permanent' }
            [pscustomobject]@{ User = [string]$m.userPrincipalName; How = if ($how) { $how } else { '-' }; State = $state }
        })

    $lead = "A pass supports point 6.7.2(h) for the group in Nis2.ServiceProviderGroupId: every current member holds the membership for a set time, through Privileged Identity Management or an expiring access package. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read."
    $facts = if ($unmanaged) { 'Privileged Identity Management does not manage this group: no membership is limited in time by it, and there is no eligible member.' } else { "Eligible members: $eligibleCount." }
    $facts += " Access packages that give the membership of the group: $giving."
    $table = "| Member | How the membership is held | Result |`n| --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object State | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.User) | $(Get-MtSafeMarkdown -Text $r.How) | $($r.State) |`n" }
    if ($rows.Count -eq 0) { $table = '' }
    if (@($rows | Where-Object { $_.State -like 'No:*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one member holds the group permanently (50 at most below).`n`n$facts`n`n$table"
        return $false
    }
    if (@($rows | Where-Object { $_.State -like 'Check*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nAt least one membership could not be decided (Check below).`n`n$facts`n`n$table" -Investigate
        return $null
    }
    $done = if ($members.Count -eq 0) { 'The group has no current member: its eligible members must request an activation.' } else { 'Every current member holds the group for a set time.' }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. $done`n`n$facts`n`n$table"
    return $true
}
