function Test-MtNis2DefenderAlertPoliciesOn {
    <#
    .SYNOPSIS
    Checks notifications and runs ORCA.242 as technical evidence for point 3.2.2 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 3.2.2 of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities automate
    monitoring to the extent feasible, and carry it out continuously or at periodic intervals. This test requires
    both checks. When CISA.MS.EXO.16.1 is absent, the pack applies its notification rule locally. It counts
    matching alert policies with NotificationEnabled on and expects six, or seven with Defender for Office 365 Plan 2.
    `ORCA.242` passes when the protection alerts that start automated investigation and response are on. Part of the
    monitoring of email threats is automated: these alert policies are set to notify, and the alerts that start
    automated investigation are on. The check reads the notification setting, not that alerts are raised or
    delivered, nor who receives them, nor how false positives are kept down, nor other workloads. Point 3.2.2 asks
    that monitoring be automated. The checks read that alert policies send notifications and that automated
    investigation is on: reading these settings as automated monitoring is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1023',
        Title = 'Alert policies of Microsoft Defender for Office 365 have notifications set, and the alerts of automated investigation are on (3.2.2)',
        Product = 'exchange',
        RelatedProduct = 'defender',
        Feature = 'alerts',
        Area = 'logging-and-detection',
        ResourceType = 'Policy',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1114.003', 'T1204.001', 'T1566'),
        Control = ('eu-2024-2690:3.2.2'),
        Service = ('ExchangeOnline', 'Graph', 'SecurityCompliance'),
        License = 'ATP_ENTERPRISE',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $alertId = 'CISA.MS.EXO.16.1'
    $checks = if (Get-MtTest -Id $alertId -ErrorAction Stop | Where-Object { $_.Id -eq $alertId }) {
        @{ Id = $alertId, 'ORCA.242' }
    } else {
        @{ Id = 'ORCA.242'; LocalCheck = Get-MtNis2ExchangeCheck -Check Notifications }
    }
    Invoke-MtNis2BuiltInCheck @checks -Scope 'Systems and services outside this Microsoft 365 tenant are not read.' -Reading 'A pass supports point 3.2.2 for email threats: alert policies are set to notify, and the alerts that start automated investigation are on.'
}
