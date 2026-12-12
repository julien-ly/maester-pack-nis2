function Test-MtNis2PasswordChangeOnHighUserRisk {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.2.2.6 as technical evidence for point 11.6.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.6.2(c) asks the relevant entities to require the change of authentication credentials initially, at
    predefined intervals and upon suspicion that the credentials were compromised. CIS.M365.5.2.2.6 reads the
    Conditional Access policies and passes when an enabled policy applies to all users and all cloud apps at
    high user risk, requires multifactor authentication and a password change, and sets the sign-in frequency to
    every time. A policy that requires risk remediation instead, which Microsoft recommends for high user risk,
    fails the check for that reason alone. It does not read the users, groups, guest or external user types and
    applications that a policy excludes, nor other policies for the same users, which can take precedence. A
    pass supports the part of 11.6.2(c) on suspicion of compromise, for the passwords of Microsoft Entra
    accounts that Microsoft Entra ID Protection rates at high risk. The initial change and the change at
    predefined intervals are not read.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1017',
        Title = 'A Conditional Access policy requires multifactor authentication and a password change for high user risk (11.6.2(c))',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'T1078.004',
        Control = ('eu-2024-2690:11.6.2(c)'),
        Service = 'Graph',
        License = 'AAD_PREMIUM_P2',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.6' -Reading 'A pass supports the part of point 11.6.2(c) on suspicion of compromise: when Microsoft Entra ID Protection rates a user at high risk, an enabled Conditional Access policy requires multifactor authentication and a password change. Not evaluated: the users, groups, guest or external user types and applications that the policy excludes, other policies for the same users, which can take precedence, the initial change and the change at predefined intervals.'
}
