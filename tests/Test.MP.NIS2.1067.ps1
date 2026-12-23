function Test-MtNis2CriticalResourcesPrivate {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 6.8.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Nis2.CriticalResourceTag identifies critical Azure resources by Name=Value. Azure Resource Graph supplies
    their public network settings. Disabled passes and a default rule allowing all networks fails. Other
    settings, including selected networks and security perimeters, need investigation. For a virtual machine,
    compare every interface it names with the interfaces and IP configurations returned. A public IP address
    fails the test. Missing interfaces or incomplete configurations require investigation. Private endpoints are
    counted. The test excludes indirect exposure through gateways, public load balancers, Front Door, Bastion and
    NAT rules, as well as security groups, firewall address ranges and perimeter rules. The result covers only
    the Azure resources this connection can read.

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
        [ValidatePattern('\A[^=''\x22\\<>%&?/\p{Cc}]{1,512}=[^''\x22\\\p{Cc}]{0,256}\z')]
        [string] $CriticalResourceTag
    )

    if (-not $PSBoundParameters.ContainsKey('CriticalResourceTag')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.CriticalResourceTag is not set. Declare the tag that marks your critical Azure resources, as Name=Value, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.CriticalResourceTag": "Criticality=Critical" } }` with your own tag. The test cannot guess which resources are critical.'
        return $null
    }

    # Name=Value; the parameter's ValidatePattern has already refused quotes and backslashes, so both go into the query as they are.
    $tagName, $tagValue = $CriticalResourceTag.Split('=', 2)
    $match = "mv-expand bagexpansion=array t = tags | where tostring(t[0]) =~ '$tagName' and tostring(t[1]) == '$tagValue'"
    try {
        $resources = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | $match | project id = tolower(id), name, type = tolower(type), pna = tostring(properties.publicNetworkAccess), acl = tostring(properties.networkAcls.defaultAction), pe = array_length(properties.privateEndpointConnections), nics = properties.networkProfile.networkInterfaces | order by id asc")
        $vms = @($resources | Where-Object { $_.type -eq 'microsoft.compute/virtualmachines' })
        $nics = @()
        if ($vms.Count -gt 0) {
            $nics = @(Invoke-MtAzureResourceGraphRequest -Query "Resources | where type =~ 'microsoft.network/networkinterfaces' | extend vm = tolower(tostring(properties.virtualMachine.id)), total = array_length(properties.ipConfigurations) | mv-expand c = properties.ipConfigurations limit 2000 | summarize pub = countif(isnotempty(tostring(c.properties.publicIPAddress.id))), seen = count(), total = max(total) by id = tolower(id), vm | order by id asc")
        }
    } catch {
        $code = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($code -notin 401, 403) { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_; return $null }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Azure Resource Graph denied access ($code). Check the Reader role on the subscriptions."
        return $null
    }
    if ($resources.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "No Azure resource that this connection can read carries the tag $(Get-MtSafeMarkdown -Text $CriticalResourceTag)."
        return $null
    }

    $rows = @(foreach ($r in $resources) {
            $state = if ($r.type -eq 'microsoft.compute/virtualmachines') {
                $expected = @($r.nics | ForEach-Object { ([string]$_.id).ToLowerInvariant() } | Where-Object { $_ })
                $read = @($nics | Where-Object { $_.vm -eq $r.id -or $_.id -in $expected })
                $missing = @($expected | Where-Object { $_ -notin @($read | ForEach-Object { $_.id }) })
                if (@($read | Where-Object { [int]$_.pub -gt 0 }).Count -gt 0) { 'No: public IP address of its own' }
                elseif (@($read | Where-Object { [int]$_.seen -lt [int]$_.total }).Count -gt 0) { 'Check: incomplete network interface' }
                elseif ($expected.Count -eq 0 -or $missing.Count -gt 0) { 'Check: missing network interface' }
                else { 'Yes: no public IP address of its own' }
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

    $lead = "A pass supports point 6.8.2(c) for resources tagged with Nis2.CriticalResourceTag. None shows public network access of its own. It does not cover untagged resources or systems outside Azure. The result covers only the Azure resources this connection can read."
    $table = "| Resource | Type | Private endpoints | Result |`n| --- | --- | --- | --- |`n"
    foreach ($r in @($rows | Sort-Object { if ($_.State -like 'No:*') { 0 } elseif ($_.State -like 'Check*') { 1 } else { 2 } }, State | Select-Object -First 50)) { $table += "| $(Get-MtSafeMarkdown -Text $r.Name) | $($r.Type) | $($r.PrivateEndpoints) | $($r.State) |`n" }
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
