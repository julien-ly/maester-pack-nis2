function Test-MtNis2DomainControllerSmbV1Off {
    <#
    .SYNOPSIS
    Runs AD-DC-02 as technical evidence for point 6.7.2(f) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.7.2(f) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities explicitly
    forbid or deactivate unneeded connections and services. AD-DC-02 reads the SMB server configuration of each
    domain controller over PowerShell remoting (`MSFT_SmbServerConfiguration`) on controllers in the forest.
    A missing response prevents a pass. The point leaves to the entity which connections and services it does not
    need. The check reads one that the guidance of Microsoft names: reading it in place of the entity's decision is
    ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1053',
        Title = 'SMBv1 is disabled on every listed domain controller in the forest (6.7.2(f))',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'infrastructure',
        ResourceType = 'DomainController',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1210',
        Control = ('eu-2024-2690:6.7.2(f)'),
        Service = 'ActiveDirectory',
        Permission = ('ActiveDirectory:Remoting:Microsoft.PowerShell', 'ActiveDirectory:Cim:root\Microsoft\Windows\SMB:MSFT_SmbServerConfiguration:Read'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $adState = Get-MtADDomainState -Categories @('DomainControllers', 'SmbConfigurations') -ErrorAction Stop
    } catch {
        $code = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($code -in 401, 403 -or (-not $code -and ($_.Exception -is [UnauthorizedAccessException] -or
                $_.Exception.Message -match 'Access (is )?denied|insufficient access rights|accès refusé|Unauthorized|Forbidden|\b(401|403)\b'))) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Check the directory permissions in the pack README.'
            return $null
        }
        throw
    }
    $known = @($adState.DomainControllers | Where-Object { $_ })
    $configs = @($adState.SmbConfigurations | Where-Object { $_ })
    if (-not $configs.Count -or (-not $known.Count -and $true -notin $configs.EnableSMB1Protocol)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No usable domain controller inventory or SMB configuration.'
        return $null
    }
    # Only a unique short name can stand in for a DNS name in this forest.
    $aliases = @{}
    foreach ($dc in $known) {
        $names = @($dc.Name, ([string]$dc.DnsHostName).Split('.')[0] | Where-Object { $_ } | Sort-Object -Unique)
        foreach ($name in $names) { $aliases[$name] = 1 + [int]$aliases[$name] }
    }
    $answered = @($configs | Where-Object { $_.DCName -and $_.EnableSMB1Protocol -is [bool] } | ForEach-Object { ([string]$_.DCName).TrimEnd('.') })
    $missing = @(foreach ($dc in $known) {
        $dns = ([string]$dc.DnsHostName).TrimEnd('.')
        if ($dns -and $dns.Contains('.') -and $dns -in $answered) { continue }
        $matched = $false
        foreach ($response in $answered) {
            if ($dns -and $response.Contains('.')) { continue }
            $short = $response.Split('.')[0]
            if ($aliases[$short] -eq 1 -and $short -in $dc.Name, $dns.Split('.')[0]) { $matched = $true; break }
        }
        if (-not $matched) { $dc }
    })
    $check = @{ Id = 'AD-DC-02'; Scope = 'Only the domain controllers listed for this forest are in scope.'; Reading = 'A pass supports point 6.7.2(f) for SMBv1. Every listed controller responded and had SMBv1 disabled.' }
    if ($missing.Count) {
        $check.LocalCheck = [pscustomobject]@{ Id = 'SMB'; Result = 'Investigate'; Body = 'Review the domain controllers without a readable SMB configuration.' }
    }
    Invoke-MtNis2BuiltInCheck @check
}
