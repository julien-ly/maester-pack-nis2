function Test-MtNis2MfaForAdminRoles {
    <#
    .SYNOPSIS
    Checks the scope and grants of a Conditional Access policy for administrative accounts.

    .DESCRIPTION
    On both catalogues the pack uses Get-MtConditionalAccessPolicy. CIS.M365.5.2.2.1 identifies the catalogue
    only. A single policy must cover all users or include all 15 CIS v7 role templates. Multiple grants must
    be required together. The test rejects application exclusions by ID. It does not evaluate application
    filters, excluded users, groups or guest types, authorisation procedures, actual role assignments or the
    methods in a custom strength.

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

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.1' `
        -Reading 'For point 11.3.2(a), the pack reads Conditional Access directly. One enabled policy must require MFA or an authentication strength for all cloud apps and either all users or all 15 reference roles, without other role exclusions than the two synchronisation roles.' `
        -Scope 'The test rejects application exclusions by ID. It does not evaluate application filters, excluded users, groups or guest types, authorisation procedures, actual role assignments or the methods in a custom strength.'
}
