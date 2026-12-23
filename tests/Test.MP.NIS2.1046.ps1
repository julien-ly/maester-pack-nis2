function Test-MtNis2AccessReviewCompleted {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 11.2.3 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.2.3 asks the relevant entities to review access rights at planned intervals, modify them based on
    organisational changes, and document the results of the review. The test lists the access review definitions and
    their instances. For each instance that ended, with the status Completed, Applying or Applied (a review that was
    stopped or reached its end keeps its decisions while Microsoft Entra ID applies them), it reads the decisions,
    and passes when a review instance ended with decisions: at least one Approve or Deny, made within the last
    Nis2.AccessReviewIntervalDays days, by the date of the decision (reviewedDateTime), not the planned end of the
    review. Not reviewed and Don't know do not count. It fails when no review exists, or none ended with a decision
    in that period. Access rights in Microsoft Entra ID were reviewed within the entity's period, and the review
    keeps its decisions. Not what each review covers, nor whether every right was reviewed, nor the changes made
    after it.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1046',
        Title = 'An access review ended with decisions within the number of days the entity sets (11.2.3)',
        Product = 'entra',
        Feature = 'identity-governance',
        Area = 'identity-lifecycle',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1078.004',
        Control = ('eu-2024-2690:11.2.3'),
        Service = 'Graph',
        License = ('AAD_PREMIUM_P2', 'Entra_Identity_Governance'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days within which the entity's access control policy has access rights reviewed.
        [MaesterParameter(Setting = 'Nis2.AccessReviewIntervalDays')]
        [ValidateRange(1, 730)]
        [int] $AccessReviewIntervalDays
    )

    if (-not $PSBoundParameters.ContainsKey('AccessReviewIntervalDays')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.AccessReviewIntervalDays is not set. Declare the number of days within which your access control policy has access rights reviewed, from 1 to 730, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.AccessReviewIntervalDays": 30 } }` with your own number of days in place of 30. The Regulation sets no value, so the pack has no default.'
        return $null
    }

    $period = if ($AccessReviewIntervalDays -eq 1) { 'day' } else { "$AccessReviewIntervalDays days" }
    $now = (Get-Date).ToUniversalTime()
    try {
        $definitions = @(Invoke-MtGraphRequest -RelativeUri 'identityGovernance/accessReviews/definitions' -Select 'id', 'displayName', 'scope')
        $reviews = @(foreach ($d in $definitions) {
                $principalQueries = @($d.scope.principalScopes | Where-Object { $_.query } | ForEach-Object { [string]$_.query })
                if ($principalQueries.Count -and -not @($principalQueries | Where-Object { $_ -notmatch '(?:^|/)servicePrincipals(?:[/?]|$)' }).Count) { continue }
                if ([string]$d.scope.query -match "\bisof\(\s*principal\s*,\s*'microsoft\.graph\.servicePrincipal'\s*\)" -and
                    [string]$d.scope.query -notmatch "\bisof\(\s*principal\s*,\s*'microsoft\.graph\.(?:user|group)'\s*\)") { continue }
                $instances = @(Invoke-MtGraphRequest -RelativeUri "identityGovernance/accessReviews/definitions/$($d.id)/instances" -Select 'id', 'status')
                $ended = @($instances | Where-Object { [string]$_.status -in 'Completed', 'Applying', 'Applied' })
                $automatic = @($instances | Where-Object { [string]$_.status -in 'AutoReviewing', 'AutoReviewed' })
                $lastAuto = $null
                $last = $null
                foreach ($i in ($ended + $automatic)) {
                    $decisions = @(Invoke-MtGraphRequest -RelativeUri "identityGovernance/accessReviews/definitions/$($d.id)/instances/$($i.id)/decisions" -Select 'decision', 'reviewedDateTime')
                    # A decision counts when a reviewer approved or denied: Not reviewed, Don't know, or a date in the future, does not.
                    foreach ($decision in $decisions) {
                        $made = ConvertTo-MtNis2UtcDate -Value $decision.reviewedDateTime
                        if ([string]$i.status -in 'AutoReviewing', 'AutoReviewed') {
                            if ([string]$decision.decision -in 'Approve', 'Deny' -and $made -and $made -le $now -and (-not $lastAuto -or $made -gt $lastAuto)) { $lastAuto = $made }
                            continue
                        }
                        if ([string]$decision.decision -in 'Approve', 'Deny' -and $made -and $made -le $now -and (-not $last -or $made -gt $last)) { $last = $made }
                    }
                }
                [pscustomobject]@{ Name = [string]$d.displayName; Ended = $ended.Count; LastAuto = $lastAuto; Last = $last }
            })
    } catch {
        $status = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($status -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the access reviews was refused: the test needs AccessReview.Read.All; delegated, Microsoft also asks for a role such as Security Reader.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    $since = $now.AddDays(-$AccessReviewIntervalDays)
    $recent = @($reviews | Where-Object { $_.Last -and $_.Last -ge $since })
    $lead = "A pass supports point 11.2.3 for access rights in Microsoft Entra ID: a review instance ended with decisions made within the last $period. A default decision counts even when no reviewer responded. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read."
    $table = "| Access review | Instances ended | Last decision (UTC) |`n| --- | --- | --- |`n"
    foreach ($r in @($reviews | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $($r.Ended) | $(if ($r.Last) { $r.Last.ToString('yyyy-MM-dd') } else { 'None' }) |`n" }
    if ($recent.Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead`n`nWell done. $(Format-MtNis2Count -Count $recent.Count -Singular 'access review' -Plural 'access reviews') ended with decisions made within the last $period.`n`n$table"
        return $true
    }
    if (@($reviews | Where-Object { $_.LastAuto -and $_.LastAuto -ge $since }).Count) {
        Add-MtTestResultDetail -Result "A recent decision belongs to an AutoReviewing or AutoReviewed instance. Check whether the review ended and which decisions were made." -Investigate
        return $null
    }
    $why = if ($reviews.Count -eq 0) { 'No access review of users was found.' } else { "No access review ended with an Approve or Deny decision made within the last $period (50 at most below).`n`n$table" }
    Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`n$why"
    return $false
}
