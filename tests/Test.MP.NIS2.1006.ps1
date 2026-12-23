function Test-MtNis2MfaForAllUsers {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.2.2.2 as technical evidence for point 11.7.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.7.1 asks the relevant entities to ensure that users are authenticated by multiple authentication
    factors or continuous authentication mechanisms for accessing the relevant entities' network and
    information systems, where appropriate, in accordance with the classification of the asset to be accessed.
    CIS.M365.5.2.2.2 reads the Conditional Access policies and passes when an enabled policy requires
    multifactor authentication, or an authentication strength, for all users and all cloud apps, with no
    condition that narrows it. It does not read the methods a custom authentication strength allows, nor the
    users, groups and guest or external user types that a policy excludes, nor an application filter. A pass
    supports 11.7.1 for sign-ins to Microsoft Entra cloud apps.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1006',
        Title = 'A Conditional Access policy requires multifactor authentication or an authentication strength for all users and all cloud apps (11.7.1)',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = ('T1078.004', 'T1110'),
        Control = ('eu-2024-2690:11.7.1'),
        Service = 'Graph',
        License = 'AAD_PREMIUM',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.2' -Reading 'A pass supports point 11.7.1 for sign-ins to Microsoft Entra cloud apps: an enabled Conditional Access policy requires multifactor authentication, or an authentication strength, for all users and all cloud apps, with an allowed exception for Microsoft Rights Management Services. Not evaluated: the users, groups and guest or external user types that the policy excludes, an application filter, and the methods a custom authentication strength allows.'
}
