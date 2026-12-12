function Test-MtNis2MfaForAdminRoles {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.2.2.1 as technical evidence for point 11.3.2(a) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.3.2(a) asks that the policies for privileged accounts and system administration accounts establish
    strong identification, authentication such as multi-factor authentication, and authorisation procedures for
    these accounts. CIS.M365.5.2.2.1 reads the Conditional Access policies and passes when an enabled policy
    requires multifactor authentication, or an authentication strength, for 15 administrative directory roles in
    all cloud apps, with no application excluded and no condition that narrows it. A policy for all users does
    not count. It does not read the methods a custom authentication strength allows, nor the users, groups and
    guest or external user types that a policy excludes, nor an application filter. A pass supports the
    authentication part of 11.3.2(a) for the accounts that hold these roles.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1012',
        Title = 'A Conditional Access policy requires multifactor authentication or an authentication strength for the administrative roles in all cloud apps (11.3.2(a))',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'privileged-access',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1078.004', 'T1110.003'),
        Control = ('eu-2024-2690:11.3.2(a)'),
        Service = 'Graph',
        License = 'AAD_PREMIUM',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.1' -Reading 'A pass supports the authentication part of point 11.3.2(a) for the accounts that hold the 15 administrative roles the check lists: an enabled Conditional Access policy requires multifactor authentication, or an authentication strength, for them in all cloud apps. Not evaluated: the users, groups and guest or external user types that the policy excludes, an application filter, and the methods a custom authentication strength allows.'
}
