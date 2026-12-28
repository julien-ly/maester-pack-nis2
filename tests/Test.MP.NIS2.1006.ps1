function Test-MtNis2MfaForAllUsers {
    <#
    .SYNOPSIS
    Checks whether a policy targets all users and cloud apps with MFA or an authentication strength.

    .DESCRIPTION
    Uses CIS.M365.5.2.2.2 on CIS v7. On v8, ASD.ISM-1504 also rejects application exclusion filters. Both look
    for a single enabled policy, without restrictions on platforms, locations, devices, clients, risks or
    authentication flows. Only Microsoft Rights Management Services may be excluded by app ID. The test does
    not assess exclusions of users, groups or guest types, the methods in a custom strength, asset
    classification or other identity providers.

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

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.2' `
        -Reading 'For point 11.7.1, a pass means one enabled policy targets all users and all cloud apps with MFA or an authentication strength. CIS v7 ignores application filters.' `
        -ReadingV8 'For point 11.7.1, the Australian ASD.ISM-1504 check looks for one enabled policy targeting all users and cloud apps with MFA or an authentication strength. It rejects application exclusion filters.' `
        -Scope 'Only Microsoft Rights Management Services may be excluded by app ID. The test does not assess exclusions of users, groups or guest types, the methods in a custom strength, asset classification or other identity providers.'
}
