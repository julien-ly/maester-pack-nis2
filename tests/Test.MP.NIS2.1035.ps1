function Test-MtNis2DefenderAntivirusOn {
    <#
    .SYNOPSIS
    Runs MT.1153, MT.1150, MT.1165 and MT.1178 as technical evidence for point 6.9.2 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    A pass supports point 6.9.2 for the Intune policies that this connection can read. The policies configure
    Defender real-time and cloud protection. Network protection and the Standard Protection attack surface
    reduction rules use block or audit mode. Profiles can count without an assignment. MT.1153, MT.1150 and
    MT.1165 combine assigned profiles by default. DefenderEndpointPolicyFiltering set to All includes unassigned
    profiles. MT.1178 combines rules across all matching profiles, assigned or not. Audit mode records events
    without blocking. The checks do not establish coverage of the same device, deployment or signature updates.
    A missing device count can also result from a failed read.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1035',
        Title = 'Intune policies configure Defender Antivirus and attack surface reduction (6.9.2)',
        Product = 'defender',
        RelatedProduct = 'intune',
        Feature = 'endpoint-antivirus',
        Area = 'devices',
        ResourceType = 'Policy',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1204.002', 'T1204.001', 'T1189', 'T1071', 'T1003.001', 'T1546.003', 'T1068'),
        Control = ('eu-2024-2690:6.9.2'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'MT.1153', 'MT.1150', 'MT.1165', 'MT.1178' -Scope 'Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.' -Reading 'A pass supports point 6.9.2 for the Intune policies that this connection can read. The policies configure Defender real-time and cloud protection. Network protection and the Standard Protection attack surface reduction rules use block or audit mode. Profiles can count without an assignment.'
}
