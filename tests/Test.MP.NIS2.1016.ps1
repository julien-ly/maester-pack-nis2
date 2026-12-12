function Test-MtNis2LegacyAuthenticationBlocked {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.2.2.3 as technical evidence for point 11.6.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.6.1 asks the relevant entities to implement secure authentication procedures and technologies based
    on access restrictions and the policy on access control. CIS.M365.5.2.2.3 reads the Conditional Access
    policies and passes when an enabled policy blocks access for all users and all cloud apps when the client is
    Exchange ActiveSync or another legacy authentication client, with no other condition that narrows it. It
    does not read the users, groups and guest or external user types that a policy excludes, nor the
    applications it excludes, by list or by filter. A pass supports 11.6.1 for sign-ins to Microsoft Entra ID:
    authentication by legacy authentication clients, which do not support multifactor authentication, is
    blocked.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1016',
        Title = 'A Conditional Access policy blocks legacy authentication for all users (11.6.1)',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = ('T1078.004', 'T1110.003'),
        Control = ('eu-2024-2690:11.6.1'),
        Service = 'Graph',
        License = 'AAD_PREMIUM',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.3' -Reading 'A pass supports point 11.6.1 for sign-ins to Microsoft Entra ID: an enabled Conditional Access policy blocks Exchange ActiveSync and other legacy authentication clients for all users. Not evaluated: the users, groups and guest or external user types that the policy excludes, and the applications it excludes, by list or by filter.'
}
