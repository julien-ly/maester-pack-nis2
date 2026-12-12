function Test-MtNis2PrivilegedRoleActivationApproved {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.3.4 and CIS.M365.5.3.5 as technical evidence for point 11.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.2.2(c) asks the relevant entities to ensure that access to network and information systems is
    authorised by the relevant persons. This test requires both checks. CIS.M365.5.3.4 and CIS.M365.5.3.5 read
    the Privileged Identity Management settings of the Global Administrator and Privileged Role Administrator
    roles, and pass when activating the role requires approval and at least one approver, a user or a group, is
    defined; they do not read who belongs to a group. A failed check fails the test, even when the other one
    does not reach a verdict. A pass supports 11.2.2(c) for the activation of these two Microsoft Entra roles.
    The checks read the role settings, not the activations or who approved them, and an active assignment needs
    no activation.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1009',
        Title = 'Activating Global Administrator or Privileged Role Administrator needs the approval of a designated approver (11.2.2(c))',
        Product = 'entra',
        Feature = 'privileged-identity-management',
        Area = 'privileged-access',
        ResourceType = 'DirectoryRole',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1078.004', 'T1548.005', 'T1098.003'),
        Control = ('eu-2024-2690:11.2.2(c)'),
        Service = 'Graph',
        License = ('AAD_PREMIUM_P2', 'Entra_Identity_Governance'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.3.4', 'CIS.M365.5.3.5' -Reading 'A pass supports point 11.2.2(c) for two Microsoft Entra roles: activating Global Administrator or Privileged Role Administrator through Privileged Identity Management needs the approval of a designated approver. The checks read the role settings, not past activations, and an active assignment needs no activation.'
}
