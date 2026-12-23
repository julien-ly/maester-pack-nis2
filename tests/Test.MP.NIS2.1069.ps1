function Test-MtNis2AzureMinimumTls {
    <#
    .SYNOPSIS
    Azure services and App Service slots have the required minimum TLS setting (9.2(b)).

    .DESCRIPTION
    Azure Resource Graph supplies minimum TLS settings for Storage, SQL servers, Service Bus, Event Hubs, web
    apps and their deployment slots. Each slot has its own setting. A lower setting needs raising even if the
    service has retired the protocol. When Nis2.MinimumTlsVersion is 1.3, a value of 1.2 for Storage or SQL
    requires investigation. Storage cannot enforce 1.3 and the Azure SQL service pages do not list 1.3 as a
    minimum. A missing or unreadable value also requires investigation. This test excludes HTTP, SCM settings,
    cipher suites, custom domains, clients and other services. The result covers only the Azure resources this
    connection can read.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1069',
        Title = 'Azure services and App Service slots have the required minimum TLS setting (9.2(b))',
        Product = 'azure',
        Feature = 'data-protection',
        Area = 'infrastructure',
        ResourceType = 'AzureResource',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1557', 'T1040'),
        Control = ('eu-2024-2690:9.2(b)'),
        Service = 'Azure',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Oldest TLS version the entity's Azure services may accept, 1.2 or 1.3.
        [MaesterParameter(Setting = 'Nis2.MinimumTlsVersion')]
        [ValidateSet('1.2', '1.3')]
        [string] $MinimumTlsVersion
    )

    if (-not $PSBoundParameters.ContainsKey('MinimumTlsVersion')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.MinimumTlsVersion is not set. Declare the oldest TLS version your Azure services may accept, 1.2 or 1.3, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.MinimumTlsVersion": "1.2" } }` with the version your policy on cryptography sets. The test cannot guess which version the entity requires.'
        return $null
    }

    # Each service writes its minimum version its own way (TLS1_2, 1.2, 1.2 under siteConfig): the test keeps the number.
    try {
        $resources = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | where type in~ ('microsoft.storage/storageaccounts', 'microsoft.sql/servers', 'microsoft.servicebus/namespaces', 'microsoft.eventhub/namespaces', 'microsoft.web/sites', 'microsoft.web/sites/slots') | project id = tolower(id), name, type = tolower(type), tls = case(isnotempty(properties.minimumTlsVersion), tostring(properties.minimumTlsVersion), isnotempty(properties.minimalTlsVersion), tostring(properties.minimalTlsVersion), tostring(properties.siteConfig.minTlsVersion)) | order by id asc")
    } catch {
        $code = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($code -notin 401, 403) { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_; return $null }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph denied access ($code). Check the Reader role on the subscriptions."
        return $null
    }
    if ($resources.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No storage account, Azure SQL server, web app, Service Bus or Event Hubs namespace can be read with this connection.'
        return $null
    }
    # Deployment slots have independent settings.
    $siteTls = @{}
    if (@($resources | Where-Object { $_.type -in 'microsoft.web/sites', 'microsoft.web/sites/slots' -and -not $_.tls }).Count -gt 0) {
        try {
            foreach ($c in @(Invoke-MtAzureResourceGraphRequest -Query "AppServiceResources | where type in~ ('microsoft.web/sites/config', 'microsoft.web/sites/slots/config') | project id, site = tostring(split(tolower(id), '/config/')[0]), tls = case(isnotempty(properties.minTlsVersion), tostring(properties.minTlsVersion), tostring(properties.MinTlsVersion)) | order by id asc")) {
                if ($c.tls) { $siteTls[$c.site] = $c.tls }
            }
        } catch {
            $code = Get-MtNis2HttpStatus -ErrorRecord $_
            if ($code -notin 401, 403) { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_; return $null }
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph denied access ($code). Check the Reader role on the subscriptions."
            return $null
        }
    }

    $wanted = [version]$MinimumTlsVersion
    $rows = @(foreach ($r in $resources) {
            $raw = if ($r.tls) { [string]$r.tls } elseif ($siteTls.ContainsKey($r.id)) { [string]$siteTls[$r.id] } else { '' }
            $num = ($raw -replace '^(?i)tls', '' -replace '_', '.').Trim()
            $state = if (-not $raw -or $raw -eq 'None') {
                'Check: minimum version unavailable'
            } elseif ($num -notmatch '^1\.[0-3]$') {
                "Check: value $raw not understood"
            } elseif ([version]$num -ge $wanted) {
                "Yes: TLS $num"
            } elseif ($wanted -eq [version]'1.3' -and [version]$num -eq [version]'1.2' -and $r.type -eq 'microsoft.storage/storageaccounts') {
                'Check: TLS 1.2 is the highest minimum Azure Storage allows'
            } elseif ($wanted -eq [version]'1.3' -and [version]$num -eq [version]'1.2' -and $r.type -eq 'microsoft.sql/servers') {
                'Check: the Azure SQL service pages do not list TLS 1.3 as a minimum'
            } else {
                "No: TLS $num, raise the setting"
            }
            [pscustomobject]@{ Name = [string]$r.name; Type = [string]$r.type; State = $state }
        })

    $lead = "A pass supports point 9.2(b). Each minimum TLS setting read meets Nis2.MinimumTlsVersion. No connection is attempted to check negotiated versions. The result covers only the Azure resources this connection can read."
    $table = "| Resource | Type | Result |`n| --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object { if ($_.State -like 'No:*') { 0 } elseif ($_.State -like 'Check*') { 1 } else { 2 } }, State | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $($r.Type) | $(Get-MtSafeMarkdown -Text $r.State) |`n" }
    $facts = "Declared: TLS $MinimumTlsVersion; read: $(Format-MtNis2Count -Count $rows.Count -Singular 'resource' -Plural 'resources')."
    if (@($rows | Where-Object { $_.State -like 'No:*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nRaise the minimum TLS setting on at least one resource (50 at most below).`n`n$facts`n`n$table"
        return $false
    }
    if (@($rows | Where-Object { $_.State -like 'Check*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nAt least one resource needs a check (Check below).`n`n$facts`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. Each minimum TLS setting meets or exceeds $MinimumTlsVersion.`n`n$facts`n`n$table"
    return $true
}
