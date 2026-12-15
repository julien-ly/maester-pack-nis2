function Test-MtNis2SuspiciousMessageReporting {
    <#
    .SYNOPSIS
    Runs CIS.M365.8.6.1 as technical evidence for point 3.3.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 3.3.1 of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities put in place
    a simple mechanism allowing their employees, suppliers, and customers to report suspicious events.
    CIS.M365.8.6.1 passes when the global messaging policy of Microsoft Teams, and only that one, lets users report
    security concerns (`AllowSecurityEndUserReporting`), and the report submission policy sends reported junk, not
    junk and phishing messages to an address of the organisation and sends reported Teams messages to that address
    rather than to Microsoft: it fails when `ReportChatMessageEnabled` is true or
    `ReportChatMessageToCustomizedAddressEnabled` is false. Employees have a simple way to report suspicious
    messages, from Outlook and Microsoft Teams, and the reports reach the organisation. Suspicious events that are
    not messages are not read.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1051',
        Title = 'Users can report suspicious messages and chats to a mailbox of the organisation (3.3.1)',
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

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.8.6.1' -Scope 'Reports by suppliers and customers, and channels other than Outlook and Microsoft Teams, are not read.' -Reading 'A pass supports point 3.3.1 for employees and the messages they receive: they can report suspicious ones from Outlook and Microsoft Teams, and the reports reach a mailbox of the organisation.'
}
