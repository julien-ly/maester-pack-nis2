function Get-MtNis2RoleHolder {
    <#
    .SYNOPSIS
    Reads active and eligible principals of one Entra role, including members of role-assignable groups.
    .DESCRIPTION
    Returns holders and gaps separately so that a known violation still takes precedence.
    A license error allows an active-only lookup. A refusal names the missing permission.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $RoleId)

    $filter = "roleDefinitionId eq '$RoleId'"
    $gaps = [System.Collections.Generic.List[string]]::new()
    $holders = @{}
    $groupPim = 'identityGovernance/privilegedAccess/group/eligibilityScheduleInstances'
    $license = 'AadPremiumLicenseRequired|Authentication_RequestFromNonPremiumTenantOrB2CTenant'
    $permission = 'RoleManagement.Read.Directory'
    try {
        try {
            $assignments = @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleAssignmentScheduleInstances' -Filter $filter -QueryParameters @{ '$expand' = 'principal' })
            $assignments += @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleEligibilityScheduleInstances' -Filter $filter -QueryParameters @{ '$expand' = 'principal' })
        } catch {
            if ([string]$_ -notmatch $license) { throw }
            $assignments = @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleAssignments' -Filter $filter -QueryParameters @{ '$expand' = 'principal' })
        }

        foreach ($a in $assignments) {
            $p = $a.principal
            if (-not $p.id) { $gaps.Add("principal $($a.principalId) missing from role $RoleId"); continue }
            if ([string]$p.'@odata.type' -ne '#microsoft.graph.group') { $holders[[string]$p.id] = $p; continue }

            # Get-MtGroupMember can return null on 404. Distinguish an unread group from an empty group.
            $permission = 'GroupMember.Read.All'
            try {
                foreach ($m in @(Invoke-MtGraphRequest -RelativeUri "groups/$($p.id)/members")) {
                    if ($m.id) { $holders[[string]$m.id] = $m }
                }
            } catch {
                if ((Get-MtNis2HttpStatus -ErrorRecord $_) -ne 404) { throw }
                $gaps.Add("group $($p.id) not found")
                continue
            }
            $permission = 'PrivilegedEligibilitySchedule.Read.AzureADGroup'
            try {
                $eligible = @(Invoke-MtGraphRequest -RelativeUri $groupPim -Filter "groupId eq '$($p.id)'" -QueryParameters @{ '$expand' = 'principal' })
            } catch {
                if ([string]$_ -match "$license|Resource type not supported for onboarding") { continue }
                if ((Get-MtNis2HttpStatus -ErrorRecord $_) -ne 404) { throw }
                $gaps.Add("eligible members of group $($p.id) not found")
                continue
            }
            foreach ($e in @($eligible | Where-Object { $_.accessId -eq 'member' })) {
                $member = $e.principal
                if (-not $member.id) { $gaps.Add("eligible member $($e.principalId) missing from group $($p.id)"); continue }
                if ([string]$member.'@odata.type' -ne '#microsoft.graph.group') { $holders[[string]$member.id] = $member; continue }
                # One level of eligibility. Deeper eligibility is reported, not silently discarded.
                try {
                    $permission = 'GroupMember.Read.All'
                    foreach ($u in @(Invoke-MtGraphRequest -RelativeUri "groups/$($member.id)/transitiveMembers/microsoft.graph.user" -Select 'id', 'userPrincipalName' -QueryParameters @{ '$count' = 'true' })) {
                        if ($u.id) { $holders[[string]$u.id] = $u }
                    }
                    $permission = 'PrivilegedEligibilitySchedule.Read.AzureADGroup'
                    $nested = @(Invoke-MtGraphRequest -RelativeUri $groupPim -Filter "groupId eq '$($member.id)'" -Select 'id', 'accessId')
                    if (@($nested | Where-Object { $_.accessId -eq 'member' }).Count) { $gaps.Add("further eligible members of group $($member.id)") }
                } catch {
                    if ($permission -eq 'PrivilegedEligibilitySchedule.Read.AzureADGroup' -and [string]$_ -match "$license|Resource type not supported for onboarding") { continue }
                    if ((Get-MtNis2HttpStatus -ErrorRecord $_) -ne 404) { throw }
                    $gaps.Add("eligible group $($member.id) not found")
                }
            }
        }
    } catch {
        if ((Get-MtNis2HttpStatus -ErrorRecord $_) -notin 401, 403) { throw }
        return [pscustomobject]@{ Denied = $permission }
    }
    return [pscustomobject]@{ Holders = $holders.Values; Gaps = $gaps; Denied = $null }
}
