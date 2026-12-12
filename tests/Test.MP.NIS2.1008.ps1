function Test-MtNis2UserConsentRestricted {
    <#
    .SYNOPSIS
    Runs EIDSCA.AP08 as technical evidence for point 11.2.2(a) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.2.2(a) asks the relevant entities to assign and revoke access rights based on the principles of
    need-to-know, least privilege and separation of duties. EIDSCA.AP08 reads the app consent policies that let
    users consent to applications on their own behalf. It passes when there is none, or only
    microsoft-user-default-low, microsoft-user-default-recommended or both, and fails when the legacy policy,
    which lets users consent to any permission that does not need an administrator, is assigned. Any other
    policy, such as the mail client policy that Microsoft turns on by default, needs a manual review: the check
    is skipped, and so is this test, unless the legacy policy is also assigned. A pass supports the least
    privilege part of 11.2.2(a) for the access rights that users can give applications. It does not read grants
    given before, nor the consent that roles allow.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1008',
        Title = 'User consent to applications is turned off or limited to the low-risk or recommended policy (11.2.2(a))',
        Product = 'entra',
        Feature = 'app-consent',
        Area = 'applications',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Low',
        Mitre = ('T1528', 'T1566.002'),
        Control = ('eu-2024-2690:11.2.2(a)'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'EIDSCA.AP08' -Reading 'A pass supports the least privilege part of point 11.2.2(a) for the access rights that users can give applications on their own behalf: user consent is turned off or limited to the low-risk or recommended policy. Grants given before and the consent that roles allow are not read.'
}
