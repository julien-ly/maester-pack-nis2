function Test-MtNis2NoPolicyDeviceNotCompliant {
    <#
    .SYNOPSIS
    Runs CIS.M365.4.1 as technical evidence for point 6.3.2(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.3.2(b) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities lay down
    and implement processes and tools to enforce the secure configurations they lay down, for newly installed
    systems and for systems in operation. CIS.M365.4.1 reads the settings of Microsoft Intune and passes when a
    device with no compliance policy assigned is marked not compliant (`secureByDefault`). A device with no
    compliance policy assigned is marked not compliant, so Conditional Access policies that require a compliant
    device deny it. The existence and assignment of compliance policies, their content and what non-compliance
    blocks are not read, nor servers or networks. The point asks for processes and tools that enforce the secure
    configurations. The check reads one setting that marks a device enrolled in Intune without a compliance policy
    as not compliant: reading that setting in place of the processes and tools is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1027',
        Title = 'Microsoft Intune marks devices with no compliance policy as not compliant (6.3.2(b))',
        Product = 'intune',
        Feature = 'device-compliance',
        Area = 'devices',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'T1078.004',
        Control = ('eu-2024-2690:6.3.2(b)'),
        Service = 'Graph',
        License = 'INTUNE_A',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.4.1' -Scope 'This check covers the Intune setting that this connection can read. It does not evaluate individual devices.' -Reading 'A pass supports point 6.3.2(b) for devices managed by Microsoft Intune: a device with no compliance policy is marked not compliant.'
}
