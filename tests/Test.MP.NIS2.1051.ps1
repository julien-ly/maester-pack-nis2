function Test-MtNis2SuspiciousMessageReporting {
    <#
    .SYNOPSIS
    Runs CIS.M365.8.6.1 as technical evidence for point 3.3.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    CIS v7 checks the Teams Global messaging policy and the report submission policy. Sending Teams reports to
    Microsoft fails the check in both versions. Maester 3.0.0 reads the three Outlook addresses but does not
    compare destinations. Maester 3.1.0-rc04 requires the same mailbox for all four report types and also fails
    if Outlook reports go to Microsoft. Neither version checks the routing rule or delivery.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1051',
        Title = 'The submission policy directs reports to a mailbox of the organisation (3.3.1)',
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

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.8.6.1' -Scope 'Reports by suppliers and customers, and channels other than Outlook and Microsoft Teams, are not read.' -Reading 'A pass supports point 3.3.1 for messages reported by employees. The policy enables custom destinations for Outlook and Teams reports. Only Maester 3.1.0-rc04 of the two versions tested requires one shared mailbox and checks that Outlook reports do not also go to Microsoft. Neither version checks delivery.'
}
