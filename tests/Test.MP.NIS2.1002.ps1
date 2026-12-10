function Test-MtNis2ThirdPartyAccessLimited {
    <#
    .SYNOPSIS
    Runs CISA.MS.AAD.8.1 and CIS.M365.7.2.9 as technical evidence for point 11.2.2(d) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.2.2(d) asks that access rights appropriately address third-party access, such as visitors,
    suppliers and service providers, in particular by limiting access rights in scope and in duration. This
    test requires both checks. CISA.MS.AAD.8.1 reads the guest user access setting of Microsoft Entra ID and
    passes when guests have limited or restricted access to directory objects: the scope part. CIS.M365.7.2.9
    reads the SharePoint Online tenant setting that makes guest access to a site or OneDrive expire, and passes
    when expiration is required and set to 30 days: the duration part. A failed check fails the test, even when
    the other one does not reach a verdict. The test declares Microsoft Graph only, although CIS.M365.7.2.9 also
    needs SharePoint Online: with both, Maester would skip it before it runs when SharePoint Online is not
    connected, and a failure of CISA.MS.AAD.8.1 would not show. A pass supports 11.2.2(d) for guests, in the
    Microsoft Entra directory for the scope and in SharePoint and OneDrive for the duration.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1002',
        Title = 'By default, guest access is limited in scope in the directory and in duration in SharePoint and OneDrive (11.2.2(d))',
        Product = 'entra',
        RelatedProduct = 'sharepoint',
        Feature = 'external-identities',
        Area = 'external-access',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Medium',
        ImplementationCost = 'Low',
        Mitre = ('T1087.003', 'T1087.004', 'T1526', 'T1069.003', 'T1213.002', 'T1530'),
        Control = ('eu-2024-2690:11.2.2(d)'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CISA.MS.AAD.8.1', 'CIS.M365.7.2.9' -Reading 'A pass supports point 11.2.2(d) for guests: by default, they have limited access to Microsoft Entra directory objects, and their access to SharePoint sites and OneDrive through sharing links or direct permissions expires, in the cases the setting covers. A guest with a directory role and a site with its own expiry setting are not read.'
}
