function Test-MtNis2ZeroHourAutoPurgeOn {
    <#
    .SYNOPSIS
    Runs ORCA.120.1, ORCA.120.2, ORCA.120.3 and CIS.M365.2.4.4 as technical evidence for point 3.5.2(a) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 3.5.2(a) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities include
    incident containment in their incident response procedures, to prevent the consequences of an incident from
    spreading. This test requires all of its checks. `ORCA.120.1`, `ORCA.120.2` and `ORCA.120.3` pass when zero-hour
    auto purge is on for phishing, malware and spam. `CIS.M365.2.4.4` passes when it is on for Microsoft Teams; it
    only checks that it is on. Microsoft acts on delivered messages that it later finds malicious: it moves them to
    Junk Email or to quarantine, or leaves them, according to the actions set in the anti-spam, anti-phishing and
    anti-malware policies, and quarantines internal Teams messages found to be malware or high confidence phishing.
    Not a guaranteed removal, nor containment for other incidents, nor eradication or recovery, nor the response
    procedures. Point 3.5.2 describes the stages of the response procedures. The checks read a setting that contains
    threats after delivery: reading that setting in place of the containment stage of the procedures is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1026',
        Title = 'Zero-hour auto purge acts on phishing, malware and spam after delivery, and on threats in Teams messages (3.5.2(a))',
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

    Invoke-MtNis2BuiltInCheck -Id 'ORCA.120.1', 'ORCA.120.2', 'ORCA.120.3', 'CIS.M365.2.4.4' -Scope 'Systems and services outside this Microsoft 365 tenant are not read.' -Reading 'A pass supports point 3.5.2(a) for email and Teams messages: zero-hour auto purge acts on delivered messages later found to be phishing, malware or spam.'
}
