function Test-MtNis2InactiveAccountsDeactivated {
    <#
    .SYNOPSIS
    Runs DISA.V-270204 with the entity's inactivity period as technical evidence for point 11.5.4 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.5.4 asks the relevant entities to regularly review the identities for network and information
    systems and their users and, if no longer needed, deactivate them without delay. DISA.V-270204 reads the
    enabled user accounts of Microsoft Entra ID, members and guests, and fails when one has had no interactive
    sign-in for the given number of days, or has never signed in and was created longer ago. The Regulation sets
    no period: this test passes the entity's own, from the Nis2.InactiveDays setting, and is skipped when it
    gets no value. A pass supports the deactivation part of 11.5.4 for Microsoft Entra user accounts.
    It does not show the review, nor that an account still in use is still needed.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1003',
        Title = 'No enabled account has gone longer without an interactive sign-in attempt than the entity allows (11.5.4)',
        Product = 'entra',
        Feature = 'identity-governance',
        Area = 'identity-lifecycle',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1078.004',
        Control = ('eu-2024-2690:11.5.4'),
        Service = 'Graph',
        License = 'AAD_PREMIUM',
        Lifecycle = 'Preview',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days without an interactive sign-in after which the entity deactivates an account.
        [MaesterParameter(Setting = 'Nis2.InactiveDays')]
        [ValidateRange(1, 365)]
        [int] $InactiveDays
    )

    if (-not $PSBoundParameters.ContainsKey('InactiveDays')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.InactiveDays is not set. Declare the number of days without an interactive sign-in after which your access control policy deactivates an account, from 1 to 365, in the GlobalSettings of maester-config.json: `"GlobalSettings": { "Nis2.InactiveDays": <days> }`. The Regulation sets no period, so the pack has no default.'
        return $null
    }

    $days = if ($InactiveDays -eq 1) { '1 day' } else { "$InactiveDays days" }
    try {
        $users = @(Invoke-MtGraphRequest -RelativeUri 'users' -Filter 'accountEnabled eq true' -Select 'id', 'userPrincipalName', 'displayName', 'userType', 'accountEnabled', 'createdDateTime', 'signInActivity' | Where-Object { $_ })
    } catch {
        if ((Get-MtNis2HttpStatus -ErrorRecord $_) -in 401, 403) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Check User.Read.All and AuditLog.Read.All.'
        } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }
    if (-not $users.Count -or @($users | Where-Object { $null -eq $_.accountEnabled }).Count) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No readable enabled users or missing accountEnabled state.'
        return $null
    }

    Invoke-MtNis2BuiltInCheck -Id 'DISA.V-270204' -Parameter @{ MaximumInactiveDays = $InactiveDays } -Reading "A pass supports the deactivation part of point 11.5.4 for Microsoft Entra user accounts: none has gone longer than $days without an interactive sign-in attempt, counted from its creation when it has none. An account with neither date is not flagged."
}
