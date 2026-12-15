function Test-MtNis2IdleSessionsEnded {
    <#
    .SYNOPSIS
    Runs DISA.V-273867 with the entity's idle period as technical evidence for point 11.6.2(e) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.6.2(e) asks the relevant entities to terminate inactive sessions after a predefined period of
    inactivity. DISA.V-273867 reads the idle session timeout of Microsoft 365 web apps and passes when it is set
    and at most the given number of minutes. The Regulation sets no period: this test passes the entity's own,
    from the Nis2.IdleSessionMinutes setting, and is skipped when it gets no value. A pass
    supports 11.6.2(e) for the Microsoft 365 web apps that the setting covers, in the cases where it signs
    users out.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1005',
        Title = 'The idle session timeout of Microsoft 365 web apps is at most the period the entity sets (11.6.2(e))',
        Product = 'microsoft-365',
        RelatedProduct = 'entra',
        Feature = 'organization-settings',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Medium',
        ImplementationCost = 'Low',
        Mitre = 'T1550.004',
        Control = ('eu-2024-2690:11.6.2(e)'),
        Service = 'Graph',
        Lifecycle = 'Preview',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Minutes of inactivity after which the entity ends a session.
        [MaesterParameter(Setting = 'Nis2.IdleSessionMinutes')]
        [ValidateRange(1, 1440)]
        [int] $IdleSessionMinutes
    )

    if (-not $PSBoundParameters.ContainsKey('IdleSessionMinutes')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.IdleSessionMinutes is not set. Declare the minutes of inactivity after which your access control policy ends a session, from 1 to 1440, in the GlobalSettings of maester-config.json: `"GlobalSettings": { "Nis2.IdleSessionMinutes": <minutes> }`. The Regulation sets no period, so the pack has no default.'
        return $null
    }

    $minutes = if ($IdleSessionMinutes -eq 1) { '1 minute' } else { "$IdleSessionMinutes minutes" }
    Invoke-MtNis2BuiltInCheck -Id 'DISA.V-273867' -Parameter @{ MaximumIdleTimeoutMinutes = $IdleSessionMinutes } -Reading "A pass supports point 11.6.2(e) for Microsoft 365 web apps: users are signed out after at most $minutes of inactivity, in the cases the setting covers. The check reads the first timeout of the first activity-based timeout policy, which can be the Azure portal's own."
}
