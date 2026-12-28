function Test-MtNis2PasswordChangeOnHighUserRisk {
    <#
    .SYNOPSIS
    Checks the policy for suspected password compromise at high user risk.

    .DESCRIPTION
    CIS.M365.5.2.2.6 identifies the catalogue only. One policy must target all users and all cloud apps. An
    application exclusion or an unknown grant can require investigation. Separate partial policies are never
    combined. Without suspected password compromise, remediation revokes sessions without changing
    credentials. It does not support guests or external users. A block takes precedence. The test does not
    assess user, group, guest or external user exclusions, actual password changes, initial changes or
    scheduled changes.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1017',
        Title = 'A Conditional Access policy requires a password change when high user risk points to a compromised password (11.6.2(c))',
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

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.6' `
        -Reading 'For point 11.6.2(c), the pack reads Conditional Access directly. At high user risk an enabled policy targeting all users and all cloud apps must require a password change with MFA or an authentication strength, or risk remediation with a built-in strength. Sign-in frequency must be every time.' `
        -Scope 'Without suspected password compromise, remediation revokes sessions without changing credentials. It does not support guests or external users. A block takes precedence. The test does not assess user, group, guest or external user exclusions, actual password changes, initial changes or scheduled changes.'
}
