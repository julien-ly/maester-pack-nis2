function Test-MtNis2ExoUnneededConnectionsOff {
    <#
    .SYNOPSIS
    Runs CIS.M365.6.5.4 and CIS.M365.6.5.5 as technical evidence for point 6.7.2(f) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.7.2(f) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities explicitly
    forbid or deactivate unneeded connections and services. This test requires all of its checks. `CIS.M365.6.5.4`
    passes when SMTP AUTH is disabled in the transport configuration of the organisation
    (`SmtpClientAuthenticationDisabled`), with basic authentication and OAuth alike. `CIS.M365.6.5.5` passes when
    `RejectDirectSend` is true: Exchange Online then rejects unauthenticated messages whose envelope sender (`MAIL
    FROM`) is in one of the accepted domains and that no eligible inbound connector matches. Two connections to
    Exchange Online are deactivated for the organisation: client submission through SMTP AUTH, whatever the
    authentication, and Direct Send from the entity's own domains. A mailbox can still be allowed SMTP AUTH on its
    own, which is not read; a message with an external envelope sender that shows an internal address in its From
    header is not rejected by `RejectDirectSend`. The point leaves to the entity which connections it does not need.
    The checks read two that a reference baseline, the CIS benchmark, names: reading that list in place of the
    entity's decision is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1030',
        Title = 'SMTP AUTH is off and Direct Send submissions are rejected in Exchange Online (6.7.2(f))',
        Product = 'exchange',
        Feature = 'client-access',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = ('T1078.004', 'T1110.003', 'T1566', 'T1684.002'),
        Control = ('eu-2024-2690:6.7.2(f)'),
        Service = 'ExchangeOnline',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.6.5.4', 'CIS.M365.6.5.5' -Scope 'Systems and services outside this Microsoft 365 tenant are not read.' -Reading 'A pass supports point 6.7.2(f) for two connections to Exchange Online: SMTP AUTH is off for the organisation, and Direct Send is rejected.'
}
