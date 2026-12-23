function Test-MtNis2MailMalwareProtection {
    <#
    .SYNOPSIS
    Checks malware quarantine and runs CIS.M365.2.1.2 and CIS.M365.2.1.5 for point 6.9.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.9.1 of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities protect their
    network and information systems against malicious and unauthorised software. This test requires all of its
    checks. `CIS.M365.2.1.2` passes when the common attachment types filter of the default anti-malware policy is on
    and covers the file types of the CIS list. The pack checks that each enabled anti-malware policy uses
    AdminOnlyAccessPolicy. It skips this check if no policy is enabled. `CIS.M365.2.1.5` passes when Safe Attachments
    for SharePoint, OneDrive and Microsoft Teams is on, Safe Documents is on, and users cannot open a file that Safe
    Documents flags. Email and the files of SharePoint, OneDrive and Teams are protected against malicious software:
    the default policy filters risky attachment types, active malware policies use AdminOnlyAccessPolicy, and Safe Attachments and
    Safe Documents are on. For the attachment filter, only the default anti-malware policy is read. Devices are read
    by `MP.NIS2.1035`.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1033',
        Title = 'Exchange Online filters risky attachment types, active malware policies use AdminOnlyAccessPolicy, and Safe Attachments covers SharePoint, OneDrive and Teams (6.9.1)',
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

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.2.1.2', 'CIS.M365.2.1.5' -LocalCheck (Get-MtNis2ExchangeCheck -Check Quarantine) -Scope 'Systems and services outside this Microsoft 365 tenant are not read.' -Reading 'A pass supports point 6.9.1 for email and collaboration files: the default policy filters risky attachment types, active malware policies use AdminOnlyAccessPolicy, and Safe Attachments and Safe Documents are on.'
}
