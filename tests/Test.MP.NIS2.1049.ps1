function Test-MtNis2EntraLogsExported {
    <#
    .SYNOPSIS
    Checks Microsoft Entra log exports as technical evidence for point 3.2.5 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 3.2.5 of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities maintain and
    back up logs for a predefined period and protect them from unauthorised access or changes. The test reads
    Microsoft Entra diagnostic settings. With fewer than two settings it uses CISA.MS.AAD.4.1. Otherwise it
    checks that each category in Nis2.EntraLogCategories, or by default each of the five named by point 3.2.3,
    is enabled in at least one setting. The destination, retention and permissions are outside the test.
    Point 3.2.5 asks that logs be kept, backed up and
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

    # The native check can ignore an unavailable category. Check the tenant's list first.
    $response = Invoke-AzRestMethod -Method GET -Path '/providers/microsoft.aadiam/diagnosticSettingsCategories?api-version=2017-04-01-preview' -ErrorAction Stop
    if ([int]$response.StatusCode -in 401, 403) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Manager denied access to the Microsoft Entra log categories ($([int]$response.StatusCode)). Check read access to microsoft.aadiam/diagnosticSettingsCategories at tenant level."
        return $null
    }
    if ([int]$response.StatusCode -ne 200) { throw "Could not read Microsoft Entra log categories (HTTP $([int]$response.StatusCode))." }
    $categories = ConvertFrom-Json -InputObject $response.Content -NoEnumerate -ErrorAction Stop
    if ($categories.value -isnot [array] -or $categories.nextLink) { throw 'Incomplete Microsoft Entra log category response.' }
    $offered = @($categories.value | ForEach-Object { [string]$_.name } | Where-Object { $_ })
    if ($offered.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Azure Resource Manager returned no Microsoft Entra log categories.'
        return $null
    }
    $unknown = @($EntraLogCategories | Where-Object { $_ -notin $offered })
    if ($unknown.Count -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The tenant offers no Microsoft Entra log category named $($unknown -join ', '), declared in Nis2.EntraLogCategories. The categories it offers: $($offered -join ', ')."
        return $null
    }

    $scope = 'Only diagnostic settings that this connection can read are evaluated. The test does not check receipt, retention or protection at the destination.'
    $reading = 'A pass supports point 3.2.5 for the Microsoft Entra logs the entity names, or by default those that point 3.2.3 names. Each requested category is enabled in at least one diagnostic setting.'

    # With several settings, Maester 3.0.0 treats a collection of false flags as true.
    $response = Invoke-AzRestMethod -Method GET -Path '/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview' -ErrorAction Stop
    if ([int]$response.StatusCode -in 401, 403) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Manager denied access to the diagnostic settings ($([int]$response.StatusCode)). Check read access to microsoft.aadiam/diagnosticSettings at tenant level."
        return $null
    }
    if ([int]$response.StatusCode -ne 200) { throw "Could not read Microsoft Entra diagnostic settings (HTTP $([int]$response.StatusCode))." }
    $body = ConvertFrom-Json -InputObject $response.Content -NoEnumerate -ErrorAction Stop
    if ($body.value -isnot [array] -or $body.nextLink) { throw 'Incomplete Microsoft Entra diagnostic settings response.' }
    $settings = @($body.value)
    if ($settings.Count -lt 2) {
        Invoke-MtNis2BuiltInCheck -Id 'CISA.MS.AAD.4.1' -Parameter @{ RequiredLogCategories = $EntraLogCategories } -Scope $scope -Reading $reading
        return
    }

    foreach ($setting in $settings) {
        if ($setting.properties.logs -isnot [array]) { throw 'Missing logs in a Microsoft Entra diagnostic setting.' }
        foreach ($log in $setting.properties.logs) {
            if (-not $log.category -or $log.enabled -isnot [bool]) { throw 'Invalid category or enabled flag in a diagnostic setting.' }
        }
    }
    $missing = @()
    $table = "| Category | Diagnostic settings that export it |`n| --- | --- |`n"
    foreach ($c in $EntraLogCategories) {
        $by = @($settings | Where-Object { @($_.properties.logs | Where-Object { $_.category -eq $c -and $_.enabled }).Count -gt 0 })
        if ($by.Count -eq 0) { $missing += $c }
        $names = if ($by.Count) { @($by | ForEach-Object { Get-MtSafeMarkdown -Text $_.name }) -join ', ' } else { 'None' }
        $table += "| $(Get-MtSafeMarkdown -Text $c) | $names |`n"
    }
    if ($missing.Count) {
        Add-MtTestResultDetail -Result "At least one requested category is disabled or absent in every setting. $scope`n`n$table"
        return $false
    }
    Add-MtTestResultDetail -Result "Well done. $reading $scope`n`n$table"
    return $true
}
