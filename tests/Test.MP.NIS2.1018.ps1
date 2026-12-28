function Test-MtNis2PhishingResistantMfaForAdmins {
    <#
    .SYNOPSIS
    Checks the phishing-resistant strength required for administrators by CIS.M365.5.2.2.5.

    .DESCRIPTION
    CIS v7 checks 15 fixed roles. CIS v8 checks assigned tenant-wide built-in roles and holders of custom or
    scoped roles. The result retains any investigation request from Maester. The test does not assess excluded
    users, groups or guest types, asset classification or how administrators actually authenticate.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1018',
        Title = 'A Conditional Access policy requires phishing-resistant authentication for the administrative roles in all cloud apps (11.6.3)',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'privileged-access',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1078.004', 'T1111'),
        Control = ('eu-2024-2690:11.6.3'),
        Service = 'Graph',
        License = 'AAD_PREMIUM',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.5' `
        -Reading 'For point 11.6.3, CIS v7 checks that a single policy explicitly includes all 15 administrative roles and requires phishing-resistant authentication for all cloud apps. Application filters and actual role assignments are outside the verdict.' `
        -ReadingV8 'For point 11.6.3, CIS v8 checks phishing-resistant authentication for the assignments Maester could read. It checks active assignments and, where available, eligible ones. An excluded application or unverified group can require investigation.' `
        -Scope 'The test does not assess excluded users, groups or guest types, asset classification or how administrators actually authenticate.'
}
