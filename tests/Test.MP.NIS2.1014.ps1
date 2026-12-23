function Test-MtNis2MfaForAzureManagement {
    <#
    .SYNOPSIS
    Runs MT.1008 as technical evidence for point 11.4.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.4.2(c) asks the relevant entities to protect access to system administration systems through
    authentication and encryption. MT.1008 reads the enabled Conditional Access policies, leaves out those that
    respond to user or sign-in risk, and passes when one has multifactor authentication among its grant
    controls, or an authentication strength that satisfies it, for all users or for 14 administrative directory
    roles, and targets the Windows Azure Service Management API, the Microsoft Admin Portals or all cloud apps.
    It does not read the exclusions or the conditions of a policy, nor how its grant controls combine. A pass
    supports the authentication part of 11.4.2(c) for Azure management or the Microsoft admin portals, whichever
    the policy targets. Encryption is not read.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1014',
        Title = 'A Conditional Access policy for Azure management or the admin portals includes multifactor authentication among its grant controls (11.4.2(c))',
        Product = 'entra',
        RelatedProduct = 'azure',
        Feature = 'conditional-access',
        Area = 'privileged-access',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1078.004', 'T1110'),
        Control = ('eu-2024-2690:11.4.2(c)'),
        Service = 'Graph',
        License = 'AAD_PREMIUM',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $null = Get-MtConditionalAccessPolicy -ErrorAction Stop
    } catch {
        if ((Get-MtNis2HttpStatus -ErrorRecord $_) -in 401, 403) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Check Policy.Read.All.'
        } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    Invoke-MtNis2BuiltInCheck -Id 'MT.1008' -Reading 'A pass supports the authentication part of point 11.4.2(c): an enabled Conditional Access policy has multifactor authentication among its grant controls for Azure management, the Microsoft admin portals or all cloud apps. Not evaluated: the exclusions and conditions of the policy, and whether multifactor authentication is offered as one choice among other grant controls.'
}
