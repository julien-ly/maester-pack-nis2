function Test-MtNis2BitLockerFullDiskEncryption {
    <#
    .SYNOPSIS
    Runs MT.1123 as technical evidence for point 9.2(a) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    A pass supports point 9.2(a). At least one Intune policy that this connection can read, assigned or not,
    selects full disk encryption as the BitLocker type for the operating system drive. Whether encryption is
    required does not affect the verdict. MT.1123 displays RequireDeviceEncryption separately. It does not check
    the actual drive state or startup authentication.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1037',
        Title = 'An Intune policy selects the full disk BitLocker encryption type for the operating system drive (9.2(a))',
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

    Invoke-MtNis2BuiltInCheck -Id 'MT.1123' -Scope 'Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.' -Reading 'A pass supports point 9.2(a). At least one Intune policy that this connection can read, assigned or not, selects full disk encryption as the BitLocker type for the operating system drive. Whether encryption is required does not affect the verdict.'
}
