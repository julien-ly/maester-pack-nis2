function Test-MtNis2AdminConsentWorkflow {
    <#
    .SYNOPSIS
    Runs CISA.MS.AAD.5.3 as technical evidence for point 11.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.2.2(c) asks the relevant entities to ensure that access to network and information systems is
    authorised by the relevant persons. CISA.MS.AAD.5.3 reads the admin consent workflow of Microsoft Entra ID
    and passes when it is turned on, reviewers are notified and at least one reviewer, a user, a group or a
    role, is designated: a user who cannot consent to an application can ask for it, and the request goes to the
    reviewers. A pass supports 11.2.2(c) for the consent to applications that users ask for. It does not show
    who a group or role covers, that requests are reviewed, nor that a reviewer holds a role that can grant the
    consent.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1010',
        Title = 'Requests for consent to applications go to designated reviewers, who are notified (11.2.2(c))',
        Product = 'entra',
        Feature = 'app-consent',
        Area = 'applications',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1098.001', 'T1098.003', 'T1528'),
        Control = ('eu-2024-2690:11.2.2(c)'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CISA.MS.AAD.5.3' -Reading 'A pass supports point 11.2.2(c) for applications that users cannot consent to themselves: their requests go to the designated reviewers, who are notified. Who a group or role entry covers, and whether a reviewer holds a role that can approve, are not read.'
}
