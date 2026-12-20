function Test-MtNis2LegacyAuthenticationBlocked {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.2.2.3 as technical evidence for point 11.6.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.6.1 asks the relevant entities to implement secure authentication procedures and technologies based
    on access restrictions and the policy on access control. CIS.M365.5.2.2.3 reads the Conditional Access
    policies. An enabled policy must target all users and all cloud apps and block both Exchange ActiveSync
    and other legacy authentication clients, with no other condition that narrows its scope. The check does
    not evaluate user or group exclusions or the types of guests and external users excluded. CIS v7 ignores
    application exclusions. In CIS v8 a policy that excludes apps by ID or by an exclusion filter does not qualify.
    A pass supports 11.6.1 for the sign-ins the policy covers. Legacy authentication clients cannot use
    multifactor authentication.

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

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.3' -Reading 'A pass supports point 11.6.1 for sign-ins to Microsoft Entra ID. An enabled Conditional Access policy targets all users and blocks Exchange ActiveSync and other legacy authentication clients. The check does not evaluate user or group exclusions or the types of guests and external users excluded. CIS v7 ignores application exclusions. CIS v8 rejects policies that exclude applications by ID or by an exclusion filter.'
}
