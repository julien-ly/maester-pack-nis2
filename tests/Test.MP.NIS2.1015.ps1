function Test-MtNis2SharedMailboxSignInBlocked {
    <#
    .SYNOPSIS
    Runs CIS.M365.1.2.2 as technical evidence for point 11.5.3 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.5.3 asks the relevant entities to only permit identities assigned to multiple persons, such as
    shared identities, where they are necessary for business or operational reasons and are subject to an
    explicit approval process and documentation, and to take them into account in the cybersecurity risk
    management framework. CIS.M365.1.2.2 lists the shared mailboxes of Exchange Online, reads in Microsoft Graph
    whether the Microsoft Entra user account of each one is enabled, and passes when none of the accounts
    returned is: an account that Microsoft Graph does not return is not counted. It is skipped when the tenant
    has no shared mailbox. A pass supports 11.5.3 for shared mailboxes only: their accounts cannot sign in, so
    the people who use a shared mailbox do so with their own accounts. It does not read other accounts that
    several people use, nor the approval process, the documentation or the risk assessment.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1015',
        Title = 'No shared mailbox allows a direct sign-in (11.5.3)',
        Product = 'microsoft-365',
        RelatedProduct = 'exchange',
        Feature = 'teams-and-groups',
        Area = 'access-control',
        ResourceType = 'Mailbox',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1078.004',
        Control = ('eu-2024-2690:11.5.3'),
        Service = ('ExchangeOnline', 'Graph'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.1.2.2' -Reading 'A pass supports point 11.5.3 for shared mailboxes: no account of a shared mailbox that Microsoft Graph returned can sign in directly, so the people who use one do so with their own accounts. An account that Graph does not return is not counted, and other accounts that several people use are not read.'
}
