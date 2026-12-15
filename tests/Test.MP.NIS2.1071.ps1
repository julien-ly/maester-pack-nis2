function Test-MtNis2IncompatibleRolesSegregated {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 1.2.5 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 1.2.5 asks the relevant entities to segregate conflicting duties and conflicting areas of responsibility,
    where applicable. The entity declares in Nis2.IncompatibleRoles the pairs of Microsoft Entra roles that its
    segregation of duties keeps apart. The test first resolves each declared ID against the role definitions of the
    tenant, by template ID or by ID, and is skipped with the ID when one is unknown, rather than reading a role that
    nobody can hold. It then reads who holds each role of the pairs, active or eligible, directly or through a
    role-assignable group, eligible members of the group included and owners not, at any scope. It fails when one
    user holds both roles of a declared pair, whatever the scope or the path. It asks for investigation when the
    eligible assignments or the eligible members of a group cannot be read, so that a holder may be missing. It
    passes otherwise. Service principals are listed when they hold a role, but a pair is judged on users only. Roles
    outside the pairs, Azure roles and the roles of other applications are not read. No user holds two Microsoft
    Entra roles that the entity declares incompatible, as roles stand at the time of the run. Which duties conflict,
    duties outside Microsoft Entra roles, and the history of assignments are not read. Point 1.2.5 asks that
    conflicting duties and areas of responsibility be segregated. The test reads that the role pairs the entity
    declares are never held by one user: reading the declared pairs as the conflicting duties is the entity's, and
    reading their separation in Microsoft Entra roles as segregation of duties is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1071',
        Title = 'No user holds two Microsoft Entra roles that the entity declares incompatible, active or eligible (1.2.5)',
        Product = 'entra',
        Feature = 'privileged-access',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'T1078.004',
        Control = ('eu-2024-2690-part2:1.2.5'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Pairs of Microsoft Entra roles that the entity's segregation of duties keeps apart, each as RoleTemplateId|RoleTemplateId.
        [MaesterParameter(Setting = 'Nis2.IncompatibleRoles')]
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\|[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string[]] $IncompatibleRoles
    )

    if (-not $PSBoundParameters.ContainsKey('IncompatibleRoles') -or @($IncompatibleRoles).Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.IncompatibleRoles is not set. Declare the pairs of Microsoft Entra roles that your segregation of duties keeps apart, each as RoleTemplateId|RoleTemplateId, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.IncompatibleRoles": [ "62e90394-69f5-4237-9190-012177145e10|5d6b6bb7-de71-4623-b4af-96380a352509" ] } }` with the template IDs of the roles that your segregation of duties keeps apart, two per value. The test cannot guess which duties conflict.'
        return $null
    }

    $pairs = @(foreach ($p in $IncompatibleRoles) { $a, $b = ([string]$p).ToLowerInvariant().Split('|', 2); if ($a -ne $b) { , @($a, $b) } })
    if ($pairs.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.IncompatibleRoles must name at least one pair of two different roles.'
        return $null
    }
    $roleIds = @($pairs | ForEach-Object { $_ } | Sort-Object -Unique)
    $unread = $false
    try {
        # Each declared ID is resolved against the role definitions, by template ID or by ID: an unknown ID is skipped, not read as a role nobody holds.
        $names = @{}; $resolved = @{}
        $defs = @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleDefinitions' -Select 'id', 'templateId', 'displayName')
        foreach ($roleId in $roleIds) {
            $d = @($defs | Where-Object { ([string]$_.templateId).ToLowerInvariant() -eq $roleId -or ([string]$_.id).ToLowerInvariant() -eq $roleId })[0]
            if (-not $d) {
                Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The role $roleId in Nis2.IncompatibleRoles is not a role definition of this tenant: check the ID."
                return $null
            }
            $resolved[$roleId] = [string]$d.id; $names[$roleId] = [string]$d.displayName
        }
        # A pair whose two values name the same role, one by its template ID and one by its ID, is not a pair.
        $same = @($pairs | Where-Object { $resolved[$_[0]] -eq $resolved[$_[1]] })
        if ($same.Count -gt 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Nis2.IncompatibleRoles names the same role twice in a pair: $(($same | ForEach-Object { $_ -join '|' }) -join ', ') ($($names[$same[0][0]]))."
            return $null
        }
        # Holders by role: user ID -> display name, for each role of the pairs.
        $holders = @{}
        $principals = @{}
        foreach ($roleId in $roleIds) {
            $holders[$roleId] = @{}
            $filter = "roleDefinitionId eq '$($resolved[$roleId])'"
            $assignments = @()
            try {
                $assignments += @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleAssignmentScheduleInstances' -Filter $filter -QueryParameters @{ '$expand' = 'principal' })
                $assignments += @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleEligibilityScheduleInstances' -Filter $filter -QueryParameters @{ '$expand' = 'principal' })
            } catch {
                if ([string]$_ -notmatch 'AadPremiumLicenseRequired') { $unread = $true }
                $assignments = @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleAssignments' -Filter $filter -QueryParameters @{ '$expand' = 'principal' })
            }
            foreach ($principal in @($assignments | ForEach-Object { $_.principal } | Where-Object { $_ } | Sort-Object id -Unique)) {
                $members = @()
                if ([string]$principal.'@odata.type' -eq '#microsoft.graph.group') {
                    $members = @(Get-MtGroupMember -GroupId $principal.id)
                    try {
                        $members += @(Invoke-MtGraphRequest -RelativeUri 'identityGovernance/privilegedAccess/group/eligibilityScheduleInstances' -Filter "groupId eq '$($principal.id)'" -QueryParameters @{ '$expand' = 'principal' } | Where-Object { [string]$_.accessId -eq 'member' } | ForEach-Object { $_.principal })
                    } catch { $unread = $true }
                } else { $members = @($principal) }
                foreach ($m in @($members | Where-Object { $_ -and $_.id })) {
                    $holders[$roleId][[string]$m.id] = $true
                    $principals[[string]$m.id] = $m
                }
            }
        }
    } catch {
        $status = $null
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        if ($status -in 401, 403 -or [string]$_ -match '(?i)\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|privileges') { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the roles and their holders needs the Microsoft Graph permissions RoleManagement.Read.Directory and GroupMember.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    $rows = @(foreach ($pair in $pairs) {
            foreach ($id in @($holders[$pair[0]].Keys | Where-Object { $holders[$pair[1]].ContainsKey($_) })) {
                $m = $principals[$id]
                $isUser = [string]$m.'@odata.type' -ne '#microsoft.graph.servicePrincipal' -and [string]$m.'@odata.type' -ne '#microsoft.graph.group'
                $who = if ($m.userPrincipalName) { [string]$m.userPrincipalName } else { [string]$m.displayName }
                [pscustomobject]@{
                    Principal = $who
                    Pair      = "$(if ($names[$pair[0]]) { $names[$pair[0]] } else { $pair[0] }) and $(if ($names[$pair[1]]) { $names[$pair[1]] } else { $pair[1] })"
                    Result    = if ($isUser) { 'No: holds both' } else { 'Listed: not a user' }
                }
            }
        })

    $lead = "A pass supports point 1.2.5 for Microsoft Entra roles: no user holds both roles of a pair in Nis2.IncompatibleRoles, active or eligible. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read."
    $facts = "Declared: $(Format-MtNis2Count -Count $pairs.Count -Singular 'pair' -Plural 'pairs') of roles."
    $table = "| Principal | Roles | Result |`n| --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object Result | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.Principal) | $(Get-MtSafeMarkdown -Text $r.Pair) | $($r.Result) |`n" }
    if (@($rows | Where-Object { $_.Result -like 'No:*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one user holds both roles of a declared pair (50 at most below).`n`n$facts`n`n$table"
        return $false
    }
    if ($unread) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nEligible assignments, or the eligible members of a group, could not be read: a holder may be missing. Check that the tenant has Microsoft Entra ID P2 and that the connection has PrivilegedEligibilitySchedule.Read.AzureADGroup.`n`n$facts" -Investigate
        return $null
    }
    $listed = if ($rows.Count -gt 0) { "`n`n$table" } else { '' }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. No user holds both roles of a declared pair.`n`n$facts$listed"
    return $true
}
