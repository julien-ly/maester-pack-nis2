function Test-MtNis2BitLockerFullDiskEncryption {
    <#
    .SYNOPSIS
    Runs MT.1123 as technical evidence for point 9.2(a) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 9.2(a) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities establish in
    their cryptography policy the type, strength and quality of the cryptographic measures that protect their
    assets, data at rest and data in transit included. MT.1123 passes when an Intune policy for Windows, an Endpoint
    Security disk encryption profile or a settings catalog policy, sets BitLocker to encrypt the full disk rather
    than the used space only. A cryptographic measure for data at rest on Windows devices managed by Intune is
    configured. Not that devices are encrypted, nor other platforms, nor data in transit. Point 9.2 says what the
    cryptography policy establishes. The check reads a configured measure of the type that 9.2(a) names, for data at
    rest: reading that configuration in place of the policy is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1037',
        Title = 'An Intune policy for Windows sets BitLocker to full disk encryption (9.2(a))',
        Product = 'intune',
        Feature = 'endpoint-security',
        Area = 'devices',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1005',
        Control = ('eu-2024-2690:9.2(a)'),
        Service = 'Graph',
        License = 'INTUNE_A',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'MT.1123' -Scope 'Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.' -Reading 'A pass supports point 9.2(a) for data at rest on Windows devices managed by Microsoft Intune: a policy sets BitLocker to encrypt the full disk.'
}
