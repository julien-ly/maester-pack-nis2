function Test-MtNis2EntraLogsExported {
    <#
    .SYNOPSIS
    Runs CISA.MS.AAD.4.1 as technical evidence for point 3.2.5 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 3.2.5 of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities maintain and
    back up logs for a predefined period and protect them from unauthorised access or changes. CISA.MS.AAD.4.1 reads
    the diagnostic settings of Microsoft Entra ID (`microsoft.aadiam/diagnosticSettings`) and passes when every
    category in `Nis2.EntraLogCategories`, or by default the five that point 3.2.3 names, is enabled in at least one
    of them. The Microsoft Entra logs that the entity names leave Microsoft Entra ID for a Log Analytics workspace,
    a storage account or an event hub, where they can be kept longer and apart from the tenant. The destination, how
    long it keeps the logs and who can change them are not read. Point 3.2.5 asks that logs be kept, backed up and
    protected. The check reads that they are sent elsewhere: reading the export as evidence that they are kept and
    backed up is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1049',
        Title = 'A diagnostic setting exports the Microsoft Entra log categories that the entity names (3.2.5)',
        Product = 'entra',
        Feature = 'monitoring',
        Area = 'logging-and-detection',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1685.002',
        Control = ('eu-2024-2690:3.2.5'),
        Service = ('Graph', 'Azure'),
        License = 'AAD_PREMIUM',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Categories of Microsoft Entra logs that the logging policy of the entity keeps outside Microsoft Entra ID, such as AuditLogs and SignInLogs.
        [MaesterParameter(Setting = 'Nis2.EntraLogCategories')]
        [string[]] $EntraLogCategories
    )

    if (-not $PSBoundParameters.ContainsKey('EntraLogCategories') -or @($EntraLogCategories).Count -eq 0) {
        # The logs that point 3.2.3 names: changes to users and permissions in AuditLogs (3.2.3(b)), and authentication events, interactive and non-interactive, of users, service principals and managed identities (3.2.3(d)).
        $EntraLogCategories = @('AuditLogs', 'SignInLogs', 'NonInteractiveUserSignInLogs', 'ServicePrincipalSignInLogs', 'ManagedIdentitySignInLogs')
    }

    # CISA.MS.AAD.4.1 ignores a declared category that the tenant does not offer: the test is skipped instead, with the category named.
    # Invoke-AzRestMethod does not throw on a 403: the status code is read, and an empty list is not taken as an answer.
    $offered = @(); $response = $null; $why = $null
    try {
        $response = Invoke-AzRestMethod -Method GET -Path '/providers/microsoft.aadiam/diagnosticSettingsCategories?api-version=2017-04-01-preview' -ErrorAction Stop
        if ([int]$response.StatusCode -eq 200) { $offered = @(($response.Content | ConvertFrom-Json).value | ForEach-Object { [string]$_.name } | Where-Object { $_ }) }
        else { $why = "status $([int]$response.StatusCode)" }
    } catch { $why = ([string]$_.Exception.Message -split "`n")[0] }
    if ($offered.Count -eq 0) {
        if (-not $why) { $why = 'an empty list' }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The Microsoft Entra log categories that the tenant offers could not be read through Azure Resource Manager ($why): the connection to Azure needs a role that reads microsoft.aadiam/diagnosticSettingsCategories at the tenant level of Azure, which Reader on a subscription does not give."
        return $null
    }
    $unknown = @($EntraLogCategories | Where-Object { $_ -notin $offered })
    if ($unknown.Count -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The tenant offers no Microsoft Entra log category named $($unknown -join ', '), declared in Nis2.EntraLogCategories. The categories it offers: $($offered -join ', ')."
        return $null
    }

    Invoke-MtNis2BuiltInCheck -Id 'CISA.MS.AAD.4.1' -Parameter @{ RequiredLogCategories = $EntraLogCategories } -Scope 'Logs of services other than Microsoft Entra ID, and what the destination does with the logs it receives, are not read.' -Reading 'A pass supports point 3.2.5 for the Microsoft Entra logs that the entity names, or by default those that point 3.2.3 names: a diagnostic setting sends each of them out of Microsoft Entra ID.'
}
