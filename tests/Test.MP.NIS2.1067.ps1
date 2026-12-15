function Test-MtNis2CriticalResourcesPrivate {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 6.8.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.8.2(c) asks the relevant entities to keep systems that are critical to the relevant entities operation
    or to safety in secured zones. The entity declares in Nis2.CriticalResourceTag the tag, as Name=Value, that
    marks its critical Azure resources. For each tagged resource, the test reads whether it has public network
    access of its own. A resource passes when its public network access is Disabled, and a virtual machine passes
    when none of its network interfaces has a public IP address of its own. A resource fails when its network rules
    allow all networks (networkAcls with the default action Allow), or when a virtual machine has a public IP
    address. It asks for investigation when public access is limited to selected networks or addresses, which the
    test cannot compare with the zone the entity means, when the resource is secured by a network security
    perimeter, whose rules it does not read, when public access is enabled on a type whose firewall rules it does
    not read, such as Azure SQL, or when the resource type exposes neither setting. Private endpoints are counted
    and reported, not required. Not read: public load balancers, Application Gateway, Front Door, Azure Bastion and
    NAT rules that can publish a resource without a public address of its own, the rules of network security
    perimeters, network security groups, Azure Firewall and the address ranges of a firewall. The Azure resources
    that the entity tags as critical have no public network access of their own: no public IP address on a virtual
    machine, and public network access disabled on the other resources. Which resources are critical, the zones
    inside Azure, what reaches the private endpoints, and what publishes a resource through another service, such as
    a load balancer or a gateway, are not read. Point 6.8.2(c) asks that critical systems be kept in secured zones.
    The test reads that tagged resources have no public network access of their own: reading that as a secured zone
    is ours, and it does not show how the zone is separated inside the network.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1067',
        Title = 'Azure resources with the tag the entity uses for critical systems have no public network access of their own (6.8.2(c))',
        Product = 'azure',
        Feature = 'access-control',
        Area = 'infrastructure',
        ResourceType = 'AzureResource',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'High',
        Mitre = ('T1190', 'T1133'),
        Control = ('eu-2024-2690:6.8.2(c)'),
        Service = 'Azure',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Tag that marks the entity's critical Azure resources, as Name=Value.
        [MaesterParameter(Setting = 'Nis2.CriticalResourceTag')]
        [ValidatePattern('\A[^=''\x22\\<>%&?/\p{Cc}]{1,512}=[^''\x22\\<>%&?/\p{Cc}]{0,256}\z')]
        [string] $CriticalResourceTag
    )

    if (-not $PSBoundParameters.ContainsKey('CriticalResourceTag')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.CriticalResourceTag is not set. Declare the tag that marks your critical Azure resources, as Name=Value, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.CriticalResourceTag": "Criticality=Critical" } }` with your own tag. The test cannot guess which resources are critical.'
        return $null
    }

    # Name=Value; the parameter's ValidatePattern has already refused quotes and backslashes, so both go into the query as they are.
    $tagName, $tagValue = $CriticalResourceTag.Split('=', 2)
    $match = "mv-expand bagexpansion=array t = tags | where tostring(t[0]) =~ '$tagName' and tostring(t[1]) =~ '$tagValue'"
    try {
        $resources = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | $match | project id = tolower(id), name, type = tolower(type), pna = tostring(properties.publicNetworkAccess), acl = tostring(properties.networkAcls.defaultAction), pe = array_length(properties.privateEndpointConnections)")
        $vms = @($resources | Where-Object { $_.type -eq 'microsoft.compute/virtualmachines' })
        $publicVms = @()
        if ($vms.Count -gt 0) {
            $publicVms = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | where type =~ 'microsoft.network/networkinterfaces' | mv-expand c = properties.ipConfigurations | where isnotempty(c.properties.publicIPAddress.id) | project vm = tolower(tostring(properties.virtualMachine.id))" | ForEach-Object { $_.vm })
        }
    } catch {
        $why = ([string]$_.Exception.Message -split "`n")[0]; if ($why.Length -gt 300) { $why = $why.Substring(0, 300) + '...' }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph could not be read: Maester is not connected to Azure, or the query was refused; the connection needs Reader on the subscriptions. The error: $why"
        return $null
    }
    if ($resources.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "No Azure resource that this connection can read carries the tag $(Get-MtSafeMarkdown -Text $CriticalResourceTag)."
        return $null
    }

    $rows = @(foreach ($r in $resources) {
            $state = if ($r.type -eq 'microsoft.compute/virtualmachines') {
                if ($r.id -in $publicVms) { 'No: public IP address of its own' } else { 'Yes: no public IP address of its own' }
            } elseif ($r.pna -eq 'Disabled') {
                'Yes: public access Disabled'
            } elseif ($r.pna -eq 'SecuredByPerimeter') {
                'Check: secured by a network security perimeter, whose rules are not read'
            } elseif ($r.acl -eq 'Deny') {
                'Check: public access limited to selected networks'
            } elseif ($r.acl -eq 'Allow') {
                'No: public access from all networks'
            } elseif ($r.pna -eq 'Enabled') {
                'Check: public access enabled, firewall rules not read'
            } else {
                'Check: no public access setting read for this type'
            }
            [pscustomobject]@{ Name = [string]$r.name; Type = [string]$r.type; PrivateEndpoints = [int]$r.pe; State = $state }
        })

    $lead = "A pass supports point 6.8.2(c) for the Azure resources tagged with Nis2.CriticalResourceTag: none has public network access of its own. Resources outside the Azure subscriptions that this connection can read, resources without the tag, and systems outside Azure are not read."
    $table = "| Resource | Type | Private endpoints | Result |`n| --- | --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object State | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $($r.Type) | $($r.PrivateEndpoints) | $($r.State) |`n" }
    if (@($rows | Where-Object { $_.State -like 'No:*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nAt least one tagged resource has public network access of its own (50 at most below).`n`n$table"
        return $false
    }
    if (@($rows | Where-Object { $_.State -like 'Check*' }).Count -gt 0) {
        Add-MtTestResultDetail -Result "$lead This run is not a pass yet.`n`nAt least one tagged resource needs a check (Check below).`n`n$table" -Investigate
        return $null
    }
    Add-MtTestResultDetail -Result "$lead`n`nWell done. No tagged resource has public network access of its own.`n`n$table"
    return $true
}
