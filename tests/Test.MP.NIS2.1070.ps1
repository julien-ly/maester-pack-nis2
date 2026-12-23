function Test-MtNis2PrivilegedAccessReviewCompleted {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 11.3.3 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.3.3 asks the relevant entities to review access rights of privileged accounts and system administration
    accounts at planned intervals and modify them based on organisational changes, and document the results of the
    review. The test lists the access review definitions whose scope reads the assignments of Microsoft Entra roles
    (roleManagement/directory/), and keeps those that cover all roles or at least one privileged role, the same set
    as MP.NIS2.1047 (Get-MtRole -CisaHighlyPrivilegedRoles). For each instance that ended, with the status
    Completed, Applying or Applied (a review that was stopped or reached its end keeps its decisions while Microsoft
    Entra ID applies them), it reads the decisions, and passes when such a review ended with decisions: at least one
    Approve or Deny, made within the last Nis2.PrivilegedAccessReviewDays days, by the date of the decision
    (reviewedDateTime). Not reviewed and Don't know do not count. It fails when no review covers all roles or a
    privileged role, or none ended with a decision in that period. A review covers all roles only when its query
    names no role definition; when it names one in a form the test does not read, the review asks for investigation
    if its decisions fall in the period. The roles each review names are listed. Reviews of role-assignable groups,
    of Azure roles and of accounts outside Microsoft Entra ID are not read. The assignments of privileged Microsoft
    Entra roles were reviewed within the entity's period, and the review keeps its decisions. Not whether every
    privileged role was in a review, nor the changes made after it.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1070',
        Title = 'An access review of privileged Microsoft Entra roles ended with decisions within the number of days the entity sets (11.3.3)',
        Product = 'entra',
        Feature = 'identity-governance',
        Area = 'privileged-access',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1078.004',
        Control = ('eu-2024-2690:11.3.3'),
        Service = 'Graph',
        License = ('AAD_PREMIUM_P2', 'Entra_Identity_Governance'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days within which the entity's access control policy has the access rights of privileged accounts reviewed.
        [MaesterParameter(Setting = 'Nis2.PrivilegedAccessReviewDays')]
        [ValidateRange(1, 730)]
        [int] $PrivilegedAccessReviewDays
    )

    if (-not $PSBoundParameters.ContainsKey('PrivilegedAccessReviewDays')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.PrivilegedAccessReviewDays is not set. Declare the number of days within which your access control policy has the access rights of privileged accounts reviewed, from 1 to 730, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.PrivilegedAccessReviewDays": 30 } }` with your own number of days in place of 30. The Regulation sets no value, so the pack has no default.'
        return $null
    }

    $period = if ($PrivilegedAccessReviewDays -eq 1) { 'day' } else { "$PrivilegedAccessReviewDays days" }
    $now = (Get-Date).ToUniversalTime()
    try {
        $all = @(Invoke-MtGraphRequest -RelativeUri 'identityGovernance/accessReviews/definitions' -Select 'id', 'displayName', 'scope')
        # Privileged Identity Management scopes a review of roles on roleAssignmentScheduleInstances or roleEligibilityScheduleInstances.
        $definitions = @($all | Where-Object { ([string]$_.scope.query + ' ' + [string]$_.scope.principalScopes.query + ' ' + [string]$_.scope.resourceScopes.query) -match '(?i)(^|/|\s)roleManagement/directory/' })
        $roleNames = @{}
        $privileged = @()
        if ($definitions.Count -gt 0) {
            foreach ($r in @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleDefinitions' -Select 'id', 'displayName')) { $roleNames[([string]$r.id).ToLowerInvariant()] = [string]$r.displayName }
            # The privileged roles: the same set as MP.NIS2.1047.
            $privileged = @(Get-MtRole -CisaHighlyPrivilegedRoles | Where-Object { $_ } | ForEach-Object { ([string]$_.id).ToLowerInvariant() })
            if (-not $privileged.Count) {
                Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'The CISA highly privileged role list is empty.'
                return $null
            }
        }
        $reviews = @(foreach ($d in $definitions) {
                $principalQueries = @($d.scope.principalScopes | Where-Object { $_.query } | ForEach-Object { [string]$_.query })
                if ($principalQueries.Count -and -not @($principalQueries | Where-Object { $_ -notmatch '(?:^|/)servicePrincipals(?:[/?]|$)' }).Count) { continue }
                if ([string]$d.scope.query -match "\bisof\(\s*principal\s*,\s*'microsoft\.graph\.servicePrincipal'\s*\)" -and
                    [string]$d.scope.query -notmatch "\bisof\(\s*principal\s*,\s*'microsoft\.graph\.(?:user|group)'\s*\)") { continue }
                $q = [string]$d.scope.query + ' ' + [string]$d.scope.principalScopes.query + ' ' + [string]$d.scope.resourceScopes.query
                $found = @([regex]::Matches($q, "(?i)(?:roleDefinitionId eq '|roleDefinitions/)([0-9a-fA-F-]{36})"))
                $ids = @($found | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } | Sort-Object -Unique)
                $complete = [regex]::Matches($q, '(?i)roleDefinition').Count -eq $found.Count
                $named = $q -match '(?i)roleDefinition'
                $roles = if ($ids.Count -gt 0) { (@($ids | ForEach-Object { if ($roleNames.ContainsKey($_)) { $roleNames[$_] } else { $_ } }) -join ', ') } elseif ($named) { 'Not read' } else { 'All roles' }
                $covers = if ($ids.Count -gt 0) { @($ids | Where-Object { $_ -in $privileged }).Count -gt 0 } elseif ($named) { 'Check' } else { $true }
                if ($q -match 'roleEligibilityScheduleInstances' -and $q -notmatch 'roleAssignmentScheduleInstances') {
                    $roles += ' (eligibility only)'
                }
                $onlyPrivileged = $complete -and $ids.Count -gt 0 -and @($ids | Where-Object { $_ -notin $privileged }).Count -eq 0
                $instances = @(Invoke-MtGraphRequest -RelativeUri "identityGovernance/accessReviews/definitions/$($d.id)/instances" -Select 'id', 'status')
                $ended = @($instances | Where-Object { [string]$_.status -in 'Completed', 'Applying', 'Applied' })
                $automatic = @($instances | Where-Object { [string]$_.status -in 'AutoReviewing', 'AutoReviewed' })
                $lastAuto = $null
                $last = $null; $lastAny = $null; $lastUnmatched = $null
                if ($covers) {
                    foreach ($i in ($ended + $automatic)) {
                        $decisions = @(Invoke-MtGraphRequest -RelativeUri "identityGovernance/accessReviews/definitions/$($d.id)/instances/$($i.id)/decisions" -Select 'decision', 'reviewedDateTime', 'resource')
                        foreach ($decision in $decisions) {
                            $made = ConvertTo-MtNis2UtcDate -Value $decision.reviewedDateTime
                            if ([string]$i.status -in 'AutoReviewing', 'AutoReviewed') {
                                if ([string]$decision.decision -in 'Approve', 'Deny' -and $made -and $made -le $now -and (-not $lastAuto -or $made -gt $lastAuto)) { $lastAuto = $made }
                                continue
                            }
                            if ([string]$decision.decision -notin 'Approve', 'Deny' -or -not $made -or $made -gt $now) { continue }
                            if (-not $lastAny -or $made -gt $lastAny) { $lastAny = $made }
                            $rid = if ([string]$decision.resource.type -eq 'DirectoryRole' -and [string]$decision.resource.id -match '^[0-9a-fA-F-]{36}\z') { ([string]$decision.resource.id).ToLowerInvariant() } else { $null }
                            if ($rid) {
                                if ($rid -in $privileged -and (-not $last -or $made -gt $last)) { $last = $made }
                            } elseif ($onlyPrivileged) {
                                if (-not $last -or $made -gt $last) { $last = $made }
                            } elseif (-not $lastUnmatched -or $made -gt $lastUnmatched) { $lastUnmatched = $made }
                        }
                    }
                }
                [pscustomobject]@{ Name = [string]$d.displayName; Roles = $roles; Privileged = $covers; Ended = $ended.Count; LastAuto = $lastAuto; Last = $last; LastAny = $lastAny; LastUnmatched = $lastUnmatched }
            })
    } catch {
        $status = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($status -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the access reviews and the role definitions was refused: the test needs AccessReview.Read.All and RoleManagement.Read.Directory; delegated, Microsoft also asks for a role such as Security Reader.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    $since = $now.AddDays(-$PrivilegedAccessReviewDays)
    $recent = @($reviews | Where-Object { $_.Privileged -is [bool] -and $_.Privileged -and $_.Last -and $_.Last -ge $since })
    $unread = @($reviews | Where-Object { ($_.Privileged -is [string] -and $_.LastAny -and $_.LastAny -ge $since) -or ($_.Privileged -is [bool] -and $_.Privileged -and $_.LastUnmatched -and $_.LastUnmatched -ge $since) })
    $lead = "A pass supports point 11.3.3 for privileged Microsoft Entra roles: a review of their assignments ended with decisions about at least one of these roles made within the last $period. A default decision counts even when no reviewer responded. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read."
    $table = "| Access review | Roles | Privileged role covered | Instances ended | Last decision (UTC) |`n| --- | --- | --- | --- | --- |`n"
    foreach ($r in @($reviews | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $(Get-MtSafeMarkdown -Text $r.Roles) | $(if ($r.Privileged -is [string]) { 'Check: roles not read' } elseif ($r.LastUnmatched) { 'Check: decision without a role' } elseif ($r.Privileged) { 'Yes' } else { 'No' }) | $($r.Ended) | $(if ($r.Last) { $r.Last.ToString('yyyy-MM-dd') } else { 'None' }) |`n" }
    if ($recent.Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead`n`nWell done. $(Format-MtNis2Count -Count $recent.Count -Singular 'review of privileged roles' -Plural 'reviews of privileged roles') ended with decisions made within the last $period.`n`n$table"
        return $true
    }
    if (@($reviews | Where-Object { $_.LastAuto -and $_.LastAuto -ge $since }).Count) {
        Add-MtTestResultDetail -Result "A recent decision belongs to an AutoReviewing or AutoReviewed instance. Check whether the review ended and which decisions were made." -Investigate
        return $null
    }
    if ($unread.Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nA review with recent decisions does not identify the roles or the role to which a decision applies.`n`n$table" -Investigate
        return $null
    }
    $why = if ($all.Count -eq 0) { 'No access review of users was found.' } elseif ($reviews.Count -eq 0) { "No review of users assigned Microsoft Entra roles was found, out of $(Format-MtNis2Count -Count $all.Count -Singular 'access review' -Plural 'access reviews') read." } elseif (@($reviews | Where-Object { $_.Privileged -is [string] -or $_.Privileged }).Count -eq 0) { "No access review covers all roles or a privileged role (50 at most below).`n`n$table" } else { "No review ended with an Approve or Deny decision on a privileged role made within the last $period (50 at most below).`n`n$table" }
    Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`n$why"
    return $false
}
