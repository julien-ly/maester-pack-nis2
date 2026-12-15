function Test-MtNis2DefenderAntivirusOn {
    <#
    .SYNOPSIS
    Runs MT.1153, MT.1150, MT.1165 and MT.1178 as technical evidence for point 6.9.2 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.9.2 of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities implement
    measures that detect or prevent the use of malicious or unauthorised software and, where appropriate, equip
    their systems with detection and response software that is updated regularly. This test requires all of its
    checks. `MT.1153`, `MT.1150` and `MT.1165` read the Microsoft Defender Antivirus policies of Intune and pass
    when real-time monitoring, cloud protection and network protection are on, network protection in block or in
    audit mode, under the `DefenderEndpointComplianceLogic` and `DefenderEndpointPolicyFiltering` settings of
    Maester, by default the effective policy among the assigned ones. `MT.1178` passes when every rule of the attack
    surface reduction Standard Protection baseline of Microsoft is set to block or audit, the rules spread across
    profiles counted together. Windows devices managed by Intune are set to detect or prevent malicious software. A
    rule, or network protection, in audit mode detects and does not block. The checks read the policies, not that
    devices apply them; not detection and response software other than Microsoft Defender. Signature updates are not
    read: `MT.1163` fixes an interval of one to four hours, which the Regulation does not set. Point 6.9.2 asks for
    measures that detect or prevent the use of malicious software. The checks read the antivirus and attack surface
    reduction settings that Intune assigns: reading these settings as the measures in place is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1035',
        Title = 'Intune turns on Defender Antivirus real-time, cloud and network protection, and attack surface reduction rules (6.9.2)',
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

    Invoke-MtNis2BuiltInCheck -Id 'MT.1153', 'MT.1150', 'MT.1165', 'MT.1178' -Scope 'Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.' -Reading 'A pass supports point 6.9.2 for Windows devices managed by Microsoft Intune: Defender Antivirus real-time, cloud and network protection are on, and the attack surface reduction rules of the Standard Protection baseline block or audit.'
}
