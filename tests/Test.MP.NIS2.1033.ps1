function Test-MtNis2MailMalwareProtection {
    <#
    .SYNOPSIS
    Runs CIS.M365.2.1.2, CISA.MS.EXO.10.2 and CIS.M365.2.1.5 as technical evidence for point 6.9.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.9.1 of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities protect their
    network and information systems against malicious and unauthorised software. This test requires all of its
    checks. `CIS.M365.2.1.2` passes when the common attachment types filter of the default anti-malware policy is on
    and covers the file types of the CIS list. `CISA.MS.EXO.10.2` passes when every enabled anti-malware policy uses
    the quarantine policy `AdminOnlyAccessPolicy`, so that only administrators can release messages quarantined as
    malware; with no enabled policy, it passes with nothing to read. `CIS.M365.2.1.5` passes when Safe Attachments
    for SharePoint, OneDrive and Microsoft Teams is on, Safe Documents is on, and users cannot open a file that Safe
    Documents flags. Email and the files of SharePoint, OneDrive and Teams are protected against malicious software:
    risky attachment types are filtered, only administrators release quarantined malware, and Safe Attachments and
    Safe Documents are on. For the attachment filter, only the default anti-malware policy is read. Devices are read
    by `MP.NIS2.1035`.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1033',
        Title = 'Exchange Online filters risky attachment types, only administrators release quarantined malware, and Safe Attachments covers SharePoint, OneDrive and Teams (6.9.1)',
        Product = 'defender',
        RelatedProduct = ('exchange', 'sharepoint', 'teams'),
        Feature = 'anti-malware',
        Area = 'email-protection',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1566.001', 'T1204.002', 'T1080'),
        Control = ('eu-2024-2690:6.9.1'),
        Service = ('ExchangeOnline', 'Graph'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.2.1.2', 'CISA.MS.EXO.10.2', 'CIS.M365.2.1.5' -Scope 'Systems and services outside this Microsoft 365 tenant are not read.' -Reading 'A pass supports point 6.9.1 for email and collaboration files: risky attachment types are filtered, only administrators release quarantined malware, and Safe Attachments and Safe Documents are on.'
}
