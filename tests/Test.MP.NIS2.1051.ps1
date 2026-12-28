function Test-MtNis2SuspiciousMessageReporting {
    <#
    .SYNOPSIS
    Checks custom reporting destinations in the global Teams policy and Exchange Online.

    .DESCRIPTION
    Runs CIS.M365.8.6.1. On CIS v8, a Teams pass is followed by a check of the first cached Exchange policy.
    Each of the three Outlook reporting options needs an enabled custom destination and at least one nonblank
    address. The check covers employee reports in Teams Global and Outlook. A Teams copy to Microsoft fails
    the test. Routing, delivery, ownership, other channels and reporting by suppliers and customers are
    outside the verdict.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1051',
        Title = 'The policy specifies custom destinations for Outlook and Teams reports (3.3.1)',
        Product = 'teams',
        RelatedProduct = 'defender',
        Feature = 'messaging',
        Area = 'email-protection',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1566',
        Control = ('eu-2024-2690:3.3.1'),
        Service = ('Teams', 'ExchangeOnline'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.8.6.1' `
        -Reading 'For point 3.3.1, CIS v7 checks custom Outlook and Teams reporting. Maester 3.0.0 does not read the Teams address. The rc04 check requires one common address and no Outlook copy to Microsoft.' `
        -ReadingV8 'For point 3.3.1, CIS v8 checks Teams reporting. The pack checks custom destinations for junk, legitimate mail and phishing reports on the same submission policy. Different addresses and an Outlook copy to Microsoft are informational.' `
        -Scope 'The check covers employee reports in Teams Global and Outlook. A Teams copy to Microsoft fails the test. Routing, delivery, ownership, other channels and reporting by suppliers and customers are outside the verdict.'
}
