function Test-MtNis2ZeroHourAutoPurgeOn {
    <#
    .SYNOPSIS
    Runs ORCA.120.1, ORCA.120.2, ORCA.120.3 and CIS.M365.2.4.4 as technical evidence for point 3.5.2(a) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 3.5.2(a) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities include
    incident containment in their incident response procedures, to prevent the consequences of an incident from
    spreading. This test requires all four checks to pass. ORCA.120.1, ORCA.120.2 and ORCA.120.3 check
    zero-hour auto purge for phishing, malware and spam. CIS.M365.2.4.4 checks Teams protection policies.
    With an empty policy list the Teams check passes in Maester 3.0.0 and fails in Maester 3.1.0-rc04.
    The configured actions can leave delivered messages in place. The settings provide partial evidence
    for containment. The checks do not assess incident response procedures, eradication or recovery.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1026',
        Title = 'Zero-hour auto purge settings for email and Teams are checked (3.5.2(a))',
        Product = 'defender',
        RelatedProduct = ('exchange', 'teams'),
        Feature = 'zero-hour-auto-purge',
        Area = 'email-protection',
        ResourceType = 'Policy',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1566', 'T1566.001'),
        Control = ('eu-2024-2690:3.5.2(a)'),
        Service = 'ExchangeOnline',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'ORCA.120.1', 'ORCA.120.2', 'ORCA.120.3', 'CIS.M365.2.4.4' -Scope 'Systems and services outside this Microsoft 365 tenant are not read.' -Reading 'A pass supports point 3.5.2(a) for email and Teams messages. The controls check zero-hour auto purge settings. SpamAction and PhishSpamAction can prevent action after delivery. With an empty Teams policy list, CIS.M365.2.4.4 passes in Maester 3.0.0 and fails in Maester 3.1.0-rc04.'
}
