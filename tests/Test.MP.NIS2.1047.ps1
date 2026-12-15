function Test-MtNis2PrivilegedSignInFromAdminWorkstation {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 11.3.2(d) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.3.2(d) asks the relevant entities to use system administration accounts only to connect to system
    administration systems. The test lists the users who hold one of the highly privileged roles of the CISA
    baseline, the roles that MP.NIS2.1025 reads, active or eligible, directly or through a role-assignable group,
    eligible members of the group included. It reads their successful sign-ins of the last 7 days and the devices of
    the group in Nis2.AdminWorkstationGroupId, nested groups included. It fails when a successful sign-in came from
    a device outside the group. It asks for investigation when the only obstacle is sign-ins without a device ID, as
    from an InPrivate window or a client that sends no device identity, or eligible assignments that it could not
    read. It passes otherwise. Limits: Microsoft Graph v1.0 gives interactive sign-ins only; the 7 days are the
    depth of observation, not a period of the Regulation; an eligible account counts even when it did not activate
    the role; roles and the group are read as they are at the time of the run, sign-ins over the last 7 days.
    Emergency access accounts, from Maester's EmergencyAccessAccounts setting, are read like the others and marked
    in the table. For the highly privileged roles read, the holders sign in only from the workstations that the
    entity designates. Not what else the workstations are used for, nor their configuration, nor the other roles,
    nor service principals. The point asks that administration accounts connect only to administration systems. The
    test reads the device each successful sign-in came from, against the group that the entity declares: reading the
    device of a sign-in in place of the systems the account connects to is ours. Point 11.4.2(a), the use of the
    administration systems for administration only, is not read: a pass says nothing about what else the
    workstations are used for.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1047',
        Title = 'Successful sign-ins of the holders of highly privileged roles come only from the administration workstations the entity designates (11.3.2(d))',
        Product = 'entra',
        Feature = 'monitoring',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'High',
        Mitre = ('T1078.004', 'T1539'),
        Control = ('eu-2024-2690:11.3.2(d)'),
        Service = 'Graph',
        License = 'AAD_PREMIUM',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Object ID of the Microsoft Entra group whose device members are the entity's administration workstations.
        [MaesterParameter(Setting = 'Nis2.AdminWorkstationGroupId', Kind = 'Entra.Group')]
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string] $AdminWorkstationGroupId,

        # Maester's emergency access accounts, marked in the table.
        [MaesterParameter(Setting = 'EmergencyAccessAccounts')]
        [object[]] $EmergencyAccessAccounts
    )

    if (-not $PSBoundParameters.ContainsKey('AdminWorkstationGroupId')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.AdminWorkstationGroupId is not set. Declare the object ID of the Microsoft Entra group whose device members are your administration workstations in maester-config.json, for example `{ "GlobalSettings": { "Nis2.AdminWorkstationGroupId": "00000000-0000-0000-0000-000000000000" } }` with the object ID of your group. The test cannot guess which devices are administration workstations.'
        return $null
    }

    try {
        # The devices of the group, nested groups included. A group that is not found, or whose devices cannot be
        # read, is a reason to skip: the test cannot compare sign-ins with an empty list.
        try {
            $devices = @(Invoke-MtGraphRequest -RelativeUri "groups/$AdminWorkstationGroupId/transitiveMembers/microsoft.graph.device" -Select 'id', 'deviceId', 'displayName' -QueryParameters @{ '$count' = 'true' })
        } catch {
            $status = $null
            try { $status = [int]$_.Exception.Response.StatusCode } catch { }
            if ($status -eq 404 -or [string]$_ -match 'Request_ResourceNotFound|does not exist') {
                Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "No group of this tenant has the object ID $AdminWorkstationGroupId, declared in Nis2.AdminWorkstationGroupId."
                return $null
            }
            throw
        }
        $allowed = @($devices | ForEach-Object { [string]$_.deviceId } | Where-Object { $_ -and $_ -ne [guid]::Empty.ToString() })
        if ($allowed.Count -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No readable device in the group in Nis2.AdminWorkstationGroupId: check the ID and Device.Read.All.'
            return $null
        }

        # The holders of the roles, active and eligible. Without Microsoft Entra ID P2 the tenant has no eligible
        # assignment, and the active ones come from roleAssignments.
        $roles = @(Get-MtRole -CisaHighlyPrivilegedRoles)
        $assignments = [System.Collections.Generic.List[object]]::new()
        $eligibleUnread = $false
        foreach ($role in $roles) {
            $filter = "roleDefinitionId eq '$($role.id)'"
            try {
                foreach ($a in @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleAssignmentScheduleInstances' -Filter "$filter and assignmentType eq 'Assigned'" -QueryParameters @{ '$expand' = 'principal' })) { $assignments.Add($a) }
                foreach ($a in @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleEligibilityScheduleInstances' -Filter $filter -QueryParameters @{ '$expand' = 'principal' })) { $assignments.Add($a) }
            } catch {
                if ([string]$_ -notmatch 'AadPremiumLicenseRequired') { $eligibleUnread = $true }
                foreach ($a in @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleAssignments' -Filter $filter -QueryParameters @{ '$expand' = 'principal' })) { $assignments.Add($a) }
            }
        }
        $users = @{}
        $groupEligibleUnread = $false
        foreach ($principal in @($assignments | ForEach-Object { $_.principal } | Where-Object { $_ } | Sort-Object id -Unique)) {
            $members = @()
            if ([string]$principal.'@odata.type' -eq '#microsoft.graph.user') { $members = @($principal) }
            elseif ([string]$principal.'@odata.type' -eq '#microsoft.graph.group') {
                $members = @(Get-MtGroupMember -GroupId $principal.id)
                # Eligible members of a role-assignable group, through Privileged Identity Management for Groups.
                try {
                    $members += @(Invoke-MtGraphRequest -RelativeUri 'identityGovernance/privilegedAccess/group/eligibilityScheduleInstances' -Filter "groupId eq '$($principal.id)'" -QueryParameters @{ '$expand' = 'principal' } | Where-Object { [string]$_.accessId -eq 'member' } | ForEach-Object { $_.principal })
                } catch { $groupEligibleUnread = $true }
            }
            foreach ($m in @($members | Where-Object { $_ -and $_.id -and $_.userPrincipalName })) { $users[[string]$m.id] = $m }
        }
        if ($users.Count -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No user holds one of the highly privileged roles read, active or eligible.'
            return $null
        }

        # Emergency access accounts are read like the others, and marked.
        $emergency = @(foreach ($entry in @($EmergencyAccessAccounts | Where-Object { $_ })) {
                $id = if ($entry.Id) { [string]$entry.Id } else { [string]$entry.UserPrincipalName }
                if ([string]$entry.Type -eq 'Group') { @(Get-MtGroupMember -GroupId $id) | ForEach-Object { [string]$_.id } } else { $id }
            })

        $since = (Get-Date).ToUniversalTime().AddDays(-7).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $empty = [guid]::Empty.ToString()
        $rows = @(foreach ($u in $users.Values) {
                $signIns = @(Invoke-MtGraphRequest -RelativeUri 'auditLogs/signIns' -Filter "userId eq '$($u.id)' and createdDateTime ge $since and status/errorCode eq 0" -Select 'id', 'createdDateTime', 'status', 'deviceDetail' |
                        Where-Object { $_.status -and [int]$_.status.errorCode -eq 0 })
                $noDevice = @($signIns | Where-Object { -not [string]$_.deviceDetail.deviceId -or [string]$_.deviceDetail.deviceId -eq $empty })
                $outside = @($signIns | Where-Object { [string]$_.deviceDetail.deviceId -and [string]$_.deviceDetail.deviceId -ne $empty -and [string]$_.deviceDetail.deviceId -notin $allowed })
                [pscustomobject]@{
                    User      = [string]$u.userPrincipalName
                    Emergency = ([string]$u.id -in $emergency -or [string]$u.userPrincipalName -in $emergency)
                    SignIns   = $signIns.Count
                    Outside   = $outside.Count
                    NoDevice  = $noDevice.Count
                }
            })
    } catch {
        $status = $null
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        if ($status -in 401, 403 -or [string]$_ -match '(?i)\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|privileges') { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the roles, their holders, the group or the sign-ins was refused: the test needs RoleManagement.Read.Directory, GroupMember.Read.All, Device.Read.All and AuditLog.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    $lead = "A pass supports point 11.3.2(d) for the highly privileged Microsoft Entra roles of the CISA baseline: in the last 7 days, their holders signed in successfully only from the administration workstations that the entity designates. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read."
    $total = [int]($rows | Measure-Object -Property SignIns -Sum).Sum
    if ($total -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "None of the $(Format-MtNis2Count -Count $rows.Count -Singular 'holder' -Plural 'holders') of the roles read signed in successfully during the last 7 days."
        return $null
    }
    $table = "| Account | Emergency access | Successful sign-ins | From another device | Without a device ID |`n| --- | --- | --- | --- | --- |`n"
    foreach ($r in @($rows | Where-Object SignIns | Sort-Object Outside, NoDevice -Descending | Select-Object -First 50)) {
        $table += "| $(Get-MtSafeMarkdown -Text $r.User) | $(if ($r.Emergency) { 'Yes' } else { 'No' }) | $($r.SignIns) | $($r.Outside) | $($r.NoDevice) |`n"
    }
    $signIns = Format-MtNis2Count -Count $total -Singular 'successful sign-in' -Plural 'successful sign-ins'
    $workstations = Format-MtNis2Count -Count $allowed.Count -Singular 'administration workstation' -Plural 'administration workstations'
    $off = [int]($rows | Measure-Object -Property Outside -Sum).Sum
    $blind = [int]($rows | Measure-Object -Property NoDevice -Sum).Sum
    $gaps = @(
        if ($eligibleUnread) { 'the eligible assignments of the roles could not be read' }
        if ($groupEligibleUnread) { 'the eligible members of a role-assignable group could not be read (PrivilegedEligibilitySchedule.Read.AzureADGroup)' }
    )
    $gapText = if ($gaps) { " Not read: $($gaps -join '; ')." } else { '' }
    # Holders without a sign-in are not in the table, so the count says how many were read.
    $quiet = @($rows | Where-Object { -not $_.SignIns }).Count
    $readText = "Read: $(Format-MtNis2Count -Count $rows.Count -Singular 'holder' -Plural 'holders') of the roles, $(Format-MtNis2Count -Count $quiet -Singular 'holder' -Plural 'holders') without a successful sign-in in the last 7 days (not in the table)."
    if ($off -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nOf the $signIns of the last 7 days, $off came from a device outside the group and $blind carried no device ID.$gapText The table shows 50 accounts at most.`n`n$readText`n`n$table"
        return $false
    }
    if ($blind -gt 0 -or $gaps) {
        $blindText = if ($blind -gt 0) { " Of the $signIns of the last 7 days, $blind carried no device ID, as from an InPrivate window or a client that sends no device identity: the test cannot tell which device they came from." } else { '' }
        Add-MtTestResultDetail -Result "$lead This run is not a pass: investigate.`n`nNo successful sign-in came from a device outside the group.$blindText$gapText`n`n$readText`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. The $signIns of the last 7 days came from the $workstations of the group.`n`n$readText`n`n$table"
    return $true
}
