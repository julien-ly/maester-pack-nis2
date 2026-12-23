function Test-MtNis2PrivilegedAndRiskAlerts {
    <#
    .SYNOPSIS
    Runs CISA.MS.AAD.7.7, CISA.MS.AAD.7.8, CISA.MS.AAD.7.9 and CISA.MS.AAD.2.2 as technical evidence for point 3.2.4 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 3.2.4 of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities review logs
    for unusual or unwanted trends, lay down alarm thresholds where appropriate, and trigger an alarm, automatically
    where appropriate, when they are exceeded. This test requires all of its checks. Privileged Identity Management:
    `CISA.MS.AAD.7.7` passes when the role settings of every highly privileged role send the notifications of
    eligible and active assignments to additional recipients; `CISA.MS.AAD.7.8`, when those of Global Administrator
    send the notification of its activation to additional recipients; `CISA.MS.AAD.7.9`, when those of the other
    highly privileged roles do. Microsoft Entra ID Protection: `CISA.MS.AAD.2.2` reads its notification settings
    through a request that Microsoft does not document and passes when at least one recipient is set for high-risk
    users. Alarms are set for two kinds of events, changes to highly privileged roles and high-risk users, with
    recipients set in the tenant. The checks read the settings, not that a notification is delivered; not alarm
    thresholds over the logs, nor the review of the logs, nor the response to an alarm. Point 3.2.4 asks for alarm
    thresholds and for alarms when they are exceeded. The checks read that notifications go to recipients set in the
    tenant: reading these notifications as the alarms of the point is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1025',
        Title = 'Notifications of the assignment and activation of highly privileged roles, and of high-risk users, are configured for recipients in the tenant (3.2.4)',
        Product = 'entra',
        Feature = 'privileged-identity-management',
        Area = 'privileged-access',
        ResourceType = 'DirectoryRole',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1098.003', 'T1548.005', 'T1136.003', 'T1078.004'),
        Control = ('eu-2024-2690:3.2.4'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $roles = @(Get-MtRole -CisaHighlyPrivilegedRoles | Where-Object { $_ })
    } catch {
        if ((Get-MtNis2HttpStatus -ErrorRecord $_) -in 401, 403) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Check RoleManagement.Read.Directory.'
        } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }
    if (-not $roles.Count) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'The list of CISA highly privileged roles is empty.'
        return $null
    }

    Invoke-MtNis2BuiltInCheck -Id 'CISA.MS.AAD.7.7', 'CISA.MS.AAD.7.8', 'CISA.MS.AAD.7.9', 'CISA.MS.AAD.2.2' -Reading 'A pass supports point 3.2.4 for two kinds of events: assigning or activating highly privileged roles, and users at high risk, are set to notify recipients.'
}
