function Test-MtNis2InfectedFileDownloadBlocked {
    <#
    .SYNOPSIS
    Runs CIS.M365.7.3.1 as technical evidence for point 6.9.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.9.1 of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities protect their
    network and information systems against malicious and unauthorised software. CIS.M365.7.3.1 passes when the
    SharePoint Online tenant setting `DisallowInfectedFileDownload` is on. Files found malicious in SharePoint and
    OneDrive stay blocked for download. Their detection is read by `MP.NIS2.1033`, through Safe Attachments.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1034',
        Title = 'Files found infected in SharePoint and OneDrive cannot be downloaded (6.9.1)',
        Product = 'sharepoint',
        RelatedProduct = 'defender',
        Feature = 'access-control',
        Area = 'email-protection',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1080', 'T1204.002'),
        Control = ('eu-2024-2690:6.9.1'),
        Service = 'SharePointOnline',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.7.3.1' -Scope 'Systems and services outside this Microsoft 365 tenant are not read.' -Reading 'A pass supports point 6.9.1 for SharePoint and OneDrive: files found infected cannot be downloaded.'
}
