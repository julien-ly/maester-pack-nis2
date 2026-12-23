function Test-MtNis2ProductionSeparated {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 6.8.2(h) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Nis2.SubscriptionEnvironments labels each subscription Production or NonProduction. Azure Resource Graph
    supplies subscriptions, virtual networks, peerings, network managers and Recovery Services backup items. A
    connected peering between the environments or a vault linking them fails. A different or missing peering
    state requires investigation. A shared hub peered with both or
    any visible Virtual Network Manager requires investigation. Managed connectivity can exist without a
    conventional peering. The test includes visible links through undeclared subscriptions. It skips declarations
    that conflict or name an unreadable subscription. It excludes VPNs, Virtual WAN hubs, private endpoints,
    network security groups, firewalls and Data Protection Backup vaults. The result covers only the Azure
    resources this connection can read.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1068',
        Title = 'No virtual network peering and no Azure Backup vault links the production subscriptions the entity names with its development and test subscriptions (6.8.2(h))',
        Product = 'azure',
        Feature = 'access-control',
        Area = 'infrastructure',
        ResourceType = 'AzureResource',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'High',
        Mitre = ('T1021', 'T1199'),
        Control = ('eu-2024-2690:6.8.2(h)'),
        Service = 'Azure',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Your Azure subscriptions, each as SubscriptionId=Production or SubscriptionId=NonProduction, NonProduction standing for development and test.
        [MaesterParameter(Setting = 'Nis2.SubscriptionEnvironments')]
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}=(Production|NonProduction)$')]
        [string[]] $SubscriptionEnvironments
    )

    if (-not $PSBoundParameters.ContainsKey('SubscriptionEnvironments') -or @($SubscriptionEnvironments).Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.SubscriptionEnvironments is not set. Declare your Azure subscriptions, each as SubscriptionId=Production or SubscriptionId=NonProduction, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.SubscriptionEnvironments": [ "00000000-0000-0000-0000-000000000001=Production", "00000000-0000-0000-0000-000000000002=NonProduction" ] } }` with your own subscription IDs, Production for production and NonProduction for development and test. The test cannot guess which subscriptions run production.'
        return $null
    }

    $kinds = @{}
    foreach ($e in $SubscriptionEnvironments) {
        $id, $kind = ([string]$e).Split('=', 2)
        $id = $id.ToLowerInvariant()
        if ($kinds.ContainsKey($id) -and $kinds[$id] -ne $kind) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The subscription $id is declared both as Production and as NonProduction in Nis2.SubscriptionEnvironments: declare each subscription once."
            return $null
        }
        $kinds[$id] = $kind
    }
    if (@($kinds.Values | Where-Object { $_ -eq 'Production' }).Count -eq 0 -or @($kinds.Values | Where-Object { $_ -eq 'NonProduction' }).Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.SubscriptionEnvironments must name at least one Production and one NonProduction subscription.'
        return $null
    }
    try {
        $seen = @(Invoke-MtAzureResourceGraphRequest -Query "ResourceContainers | where type =~ 'microsoft.resources/subscriptions' | project id, sub = tolower(subscriptionId) | order by id asc" | ForEach-Object { $_.sub })
        $managers = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | where type =~ 'microsoft.network/networkmanagers' | project id, name | order by id asc")
        $peerings = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | where type =~ 'microsoft.network/virtualnetworks' | mv-expand p = properties.virtualNetworkPeerings limit 2000 | where isnotempty(p) | project id = tostring(p.id), vnet = tolower(id), name, remote = tolower(tostring(p.properties.remoteVirtualNetwork.id)), state = tostring(p.properties.peeringState) | order by id asc")
        $vnetSubs = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | where type =~ 'microsoft.network/virtualnetworks' | project id, sub = tolower(subscriptionId) | order by id asc" | ForEach-Object { $_.sub })
        $items = @(Invoke-MtAzureResourceGraphRequest -Query "RecoveryServicesResources | where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems' | project id, vault = tostring(split(tolower(id), '/backupfabrics/')[0]), source = tolower(tostring(properties.sourceResourceId)) | where isnotempty(source) | order by id asc")
    } catch {
        $code = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($code -notin 401, 403) { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_; return $null }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph denied access ($code). Check the Reader role on the subscriptions."
        return $null
    }

    # Every declared subscription must be readable: a subscription that this connection cannot see would pass unseen.
    $missing = @($kinds.Keys | Where-Object { $_ -notin $seen } | Sort-Object)
    if ($missing.Count -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "This Azure connection cannot read the subscription $($missing -join ', ') declared in Nis2.SubscriptionEnvironments: check the ID, or give the connection the Reader role on it."
        return $null
    }
    $declared = @($vnetSubs | Where-Object { $kinds.ContainsKey($_) }).Count + @($items | Where-Object { $kinds.ContainsKey(($_.vault.Split('/'))[2]) -or $kinds.ContainsKey(($_.source.Split('/'))[2]) }).Count
    if ($declared -eq 0 -and $managers.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'The subscriptions in Nis2.SubscriptionEnvironments have no virtual network and no backup item that this connection can read.'
        return $null
    }

    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($manager in $managers) {
        $rows.Add([pscustomobject]@{ Link = 'Network manager'; From = [string]$manager.name; To = '-'; Result = 'Check: review managed connectivity' })
    }
    $hubs = @{}
    foreach ($p in $peerings) {
        $a = ($p.vnet.Split('/'))[2]; $b = if ($p.remote) { ($p.remote.Split('/'))[2] } else { '' }
        $ka = $kinds[$a]; $kb = $kinds[$b]
        if ($ka -and $kb -and $ka -ne $kb) {
            $result = if ($p.state -eq 'Connected') { 'No: production and development or test' }
            elseif ($p.state) { "Check: peering state $(Get-MtSafeMarkdown -Text $p.state)" }
            else { 'Check: peering state not read' }
            $rows.Add([pscustomobject]@{ Link = 'Peering'; From = [string]$p.name; To = (($p.remote.Split('/'))[-1]); Result = $result })
        } elseif (-not $ka -and $kb) {
            if (-not $hubs.ContainsKey($p.vnet)) { $hubs[$p.vnet] = [System.Collections.Generic.HashSet[string]]::new() }
            $null = $hubs[$p.vnet].Add($kb)
        } elseif ($ka -and -not $kb -and $p.remote) {
            if (-not $hubs.ContainsKey($p.remote)) { $hubs[$p.remote] = [System.Collections.Generic.HashSet[string]]::new() }
            $null = $hubs[$p.remote].Add($ka)
        }
    }
    foreach ($h in $hubs.Keys) {
        if ($hubs[$h].Count -gt 1) { $rows.Add([pscustomobject]@{ Link = 'Shared network'; From = (($h.Split('/'))[-1]); To = 'production and development or test'; Result = 'Check: undeclared network peered with both' }) }
    }
    foreach ($i in $items) {
        $kv = $kinds[($i.vault.Split('/'))[2]]; $ks = $kinds[($i.source.Split('/'))[2]]
        if ($kv -and $ks -and $kv -ne $ks) {
            $rows.Add([pscustomobject]@{ Link = 'Backup'; From = (($i.source.Split('/'))[-1]); To = (($i.vault.Split('/'))[-1]); Result = "No: $ks resource in a $kv vault" })
        }
    }
    # A vault that protects resources of both kinds links them, wherever the vault is, declared subscription or not.
    foreach ($v in @($items | Group-Object vault)) {
        $both = @($v.Group | ForEach-Object { $kinds[($_.source.Split('/'))[2]] } | Where-Object { $_ } | Sort-Object -Unique)
        if ($both.Count -gt 1 -and -not @($rows | Where-Object { $_.Link -eq 'Backup' -and $_.To -eq (($v.Name.Split('/'))[-1]) }).Count) {
            $rows.Add([pscustomobject]@{ Link = 'Backup'; From = 'production and development or test'; To = (($v.Name.Split('/'))[-1]); Result = 'No: one vault backs up both kinds' })
        }
    }

    $lead = "A pass supports point 6.8.2(h). No visible peering or Recovery Services vault links production with development or test in Nis2.SubscriptionEnvironments. Connections through other mechanisms remain outside the test. The result covers only the Azure resources this connection can read."
    $table = "| Link | From | To | Result |`n| --- | --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object { if ($_.Result -like 'No:*') { 0 } elseif ($_.Result -like 'Check*') { 1 } else { 2 } }, Result | Select-Object -First 50)) { $table += "| $($r.Link) | $(Get-MtSafeMarkdown -Text $r.From) | $(Get-MtSafeMarkdown -Text $r.To) | $($r.Result) |`n" }
    $prod = @($kinds.Values | Where-Object { $_ -eq 'Production' }).Count
    $facts = "Declared: $(Format-MtNis2Count -Count $prod -Singular 'production subscription' -Plural 'production subscriptions') and $(Format-MtNis2Count -Count ($kinds.Count - $prod) -Singular 'development and test subscription' -Plural 'development and test subscriptions'); read: $(Format-MtNis2Count -Count $peerings.Count -Singular 'peering' -Plural 'peerings') and $(Format-MtNis2Count -Count $items.Count -Singular 'backup item' -Plural 'backup items')."
    if (@($rows | Where-Object { $_.Result -like 'No:*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one peering or vault links production with development and test (50 at most below).`n`n$facts`n`n$table"
        return $false
    }
    if ($rows.Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nReview peering states, visible network managers and undeclared networks peered with both environments (Check below).`n`n$facts`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. No peering and no backup vault links production with development and test.`n`n$facts"
    return $true
}
