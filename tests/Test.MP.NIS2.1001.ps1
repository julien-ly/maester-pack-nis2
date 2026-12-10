function Test-MtNis2PrivilegedRolesActivated {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.3.1 as technical evidence for point 11.3.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.3.2(c) asks that the policies for privileged accounts and system administration accounts
    individualise and restrict system administration privileges to the highest extent possible. CIS.M365.5.3.1
    reads the active assignments to the privileged Microsoft Entra directory roles: users and groups pass when
    the role was activated through Privileged Identity Management, service principals when the assignment has
    an end date, and up to two emergency access accounts listed as users in EmergencyAccessAccounts may keep a permanent
    Global Administrator assignment. A pass supports the restriction part of 11.3.2(c) for Microsoft Entra
    directory roles only. It does not show that privileges are individualised, nor the policy that 11.3.2 asks for.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1001',
        Title = 'Privileged directory roles are activated when needed, apart from the exceptions the check allows (11.3.2(c))',
        Product = 'entra',
        Feature = 'privileged-identity-management',
        Area = 'privileged-access',
        ResourceType = 'DirectoryRole',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1078.004', 'T1098.003'),
        Control = ('eu-2024-2690:11.3.2(c)'),
        Service = 'Graph',
        License = ('AAD_PREMIUM_P2', 'Entra_Identity_Governance'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.3.1' -Reading 'A pass supports the restriction part of point 11.3.2(c) for Microsoft Entra directory roles: no privileged role is held through a standing assignment outside the cases the check allows.'
}
