function Test-MtNis2AzureMinimumTls {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 9.2(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 9.2(b) asks the relevant entities to establish the protocols or families of protocols to be adopted, as
    well as the cryptographic algorithms, cipher strength, cryptographic solutions and usage practices to be
    approved and required for use. The entity declares in Nis2.MinimumTlsVersion the oldest TLS version, 1.2 or 1.3,
    that its Azure services may accept. For each storage account, Azure SQL server, Service Bus namespace, Event
    Hubs namespace and App Service web app, the test reads the minimum TLS version set on the resource. A resource
    passes when that version is the declared one or newer, and fails when it is older. It asks for investigation
    when no minimum version is set on the resource or the test cannot read it, since the service default then
    applies and the test does not read it. When the configuration of the web apps cannot be read, the test is
    skipped and says so. Not read: whether a storage account or a web app also accepts plain HTTP
    (supportsHttpsTrafficOnly, httpsOnly), the minimum TLS version of the deployment site of a web app
    (scmMinTlsVersion), cipher suites, TLS on other resource types and on custom domains, and the clients that
    connect. The Azure services read refuse connections over TLS versions older than the one the entity sets. Which
    cipher suites they accept, other services and systems outside Azure are not read. Point 9.2(b) asks that the
    policy on cryptography establish the protocols to be adopted. The test reads that a minimum TLS version is
    enforced on Azure services: reading that setting as the protocol the policy adopts is ours, and it does not read
    the policy itself.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1069',
        Title = 'Azure storage accounts, SQL servers, web apps, Service Bus and Event Hubs namespaces refuse TLS versions older than the one the entity sets (9.2(b))',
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
        [ValidatePattern('^1\.[23]$')]
        [string] $MinimumTlsVersion
    )

    if (-not $PSBoundParameters.ContainsKey('MinimumTlsVersion')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.MinimumTlsVersion is not set. Declare the oldest TLS version your Azure services may accept, 1.2 or 1.3, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.MinimumTlsVersion": "1.2" } }` with the version your policy on cryptography sets. The test cannot guess which version the entity requires.'
        return $null
    }

    # Each service writes its minimum version its own way (TLS1_2, 1.2, 1.2 under siteConfig): the test keeps the number.
    try {
        $resources = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | where type in~ ('microsoft.storage/storageaccounts', 'microsoft.sql/servers', 'microsoft.servicebus/namespaces', 'microsoft.eventhub/namespaces', 'microsoft.web/sites') | project id = tolower(id), name, type = tolower(type), tls = case(isnotempty(properties.minimumTlsVersion), tostring(properties.minimumTlsVersion), isnotempty(properties.minimalTlsVersion), tostring(properties.minimalTlsVersion), tostring(properties.siteConfig.minTlsVersion))")
    } catch {
        $why = ([string]$_.Exception.Message -split "`n")[0]; if ($why.Length -gt 300) { $why = $why.Substring(0, 300) + '...' }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph could not be read: Maester is not connected to Azure, or the query was refused; the connection needs Reader on the subscriptions. The error: $why"
        return $null
    }
    if ($resources.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No storage account, Azure SQL server, web app, Service Bus or Event Hubs namespace can be read with this connection.'
        return $null
    }
    # The minimum TLS version of a web app sits in its configuration; when that table cannot be read, the test is skipped and says so.
    $siteTls = @{}
    if (@($resources | Where-Object { $_.type -eq 'microsoft.web/sites' -and -not $_.tls }).Count -gt 0) {
        try {
            foreach ($c in @(Invoke-MtAzureResourceGraphRequest -Query "AppServiceResources | where type =~ 'microsoft.web/sites/config' | project site = tolower(tostring(split(id, '/config/')[0])), tls = case(isnotempty(properties.minTlsVersion), tostring(properties.minTlsVersion), tostring(properties.MinTlsVersion))")) {
                if ($c.tls) { $siteTls[$c.site] = $c.tls }
            }
        } catch {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The configuration of the web apps (AppServiceResources in Azure Resource Graph) could not be read: $(([string]$_.Exception.Message -split "`n")[0])"
            return $null
        }
    }

    $wanted = [version]$MinimumTlsVersion
    $rows = @(foreach ($r in $resources) {
            $raw = if ($r.tls) { [string]$r.tls } elseif ($siteTls.ContainsKey($r.id)) { [string]$siteTls[$r.id] } else { '' }
            $num = ($raw -replace '^(?i)tls', '' -replace '_', '.').Trim()
            $state = if (-not $raw -or $raw -eq 'None') {
                'Check: no minimum version read, the service default applies'
            } elseif ($num -notmatch '^1\.[0-3]$') {
                "Check: value $raw not understood"
            } elseif ([version]$num -ge $wanted) {
                "Yes: TLS $num"
            } else {
                "No: TLS $num"
            }
            [pscustomobject]@{ Name = [string]$r.name; Type = [string]$r.type; State = $state }
        })

    $lead = "A pass supports point 9.2(b) for the Azure storage accounts, SQL servers, web apps, Service Bus and Event Hubs namespaces read: none accepts a TLS version older than Nis2.MinimumTlsVersion. Resources outside the Azure subscriptions that this connection can read, other resource types, and systems outside Azure are not read."
    $table = "| Resource | Type | Result |`n| --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object State | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $($r.Type) | $(Get-MtSafeMarkdown -Text $r.State) |`n" }
    $facts = "Declared: TLS $MinimumTlsVersion; read: $(Format-MtNis2Count -Count $rows.Count -Singular 'resource' -Plural 'resources')."
    if (@($rows | Where-Object { $_.State -like 'No:*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one resource accepts an older TLS version (50 at most below).`n`n$facts`n`n$table"
        return $false
    }
    if (@($rows | Where-Object { $_.State -like 'Check*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nAt least one resource needs a check (Check below).`n`n$facts`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. No resource read accepts a TLS version older than TLS $MinimumTlsVersion.`n`n$facts`n`n$table"
    return $true
}
