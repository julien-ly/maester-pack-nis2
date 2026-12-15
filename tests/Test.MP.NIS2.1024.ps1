function Test-MtNis2MailboxAuditOn {
    <#
    .SYNOPSIS
    Runs CIS.M365.6.1.1, CIS.M365.6.1.2 and CIS.M365.6.1.3 as technical evidence for point 3.2.3(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 3.2.3(c) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities include in
    their logs, where appropriate, access to systems and applications. This test requires all of its checks.
    `CIS.M365.6.1.1` passes when `AuditDisabled` is false, so that mailbox auditing is on by default for every
    mailbox. `CIS.M365.6.1.2` reads every user mailbox and passes when auditing is on and the actions audited for
    administrators, delegates and owners include the set that the CIS benchmark recommends, `MailItemsAccessed`
    included. `CIS.M365.6.1.3` passes when no account bypasses mailbox audit logging. Access to user mailboxes, by
    their owners, delegates and administrators, is recorded for the actions that the benchmark recommends. User
    mailboxes only: other mailboxes and access to other applications are not read here. Point 3.2.3(c) asks that
    logs include access to systems and applications. The checks read that mailbox auditing is on and records the
    recommended actions: reading that setting as those logs, for mailboxes, is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1024',
        Title = 'Mailbox auditing is on, user mailboxes audit the recommended actions, and no account bypasses it (3.2.3(c))',
        Product = 'exchange',
        Feature = 'mailbox-auditing',
        Area = 'logging-and-detection',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1685.002',
        Control = ('eu-2024-2690:3.2.3(c)'),
        Service = 'ExchangeOnline',
        LongRunning,
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.6.1.1', 'CIS.M365.6.1.2', 'CIS.M365.6.1.3' -Scope 'Systems and services outside this Microsoft 365 tenant are not read.' -Reading 'A pass supports point 3.2.3(c) for one application, the user mailboxes of Exchange Online: auditing is on, records the recommended actions, and no account bypasses it.'
}
