function Test-MtNis2DomainAdministratorNoSpn {
    <#
    .SYNOPSIS
    Runs AD-SPN-12 as technical evidence for point 11.3.2(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.3.2(b) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities set up
    specific accounts to be used for system administration operations exclusively. AD-SPN-12 reads the built-in
    Administrator account of the domain, whose relative identifier is 500, and passes when it has no service
    principal name; despite its title, the other members of Domain Admins are not read. The built-in Administrator
    account of the domain does not also serve as a service account, and so cannot be targeted by Kerberoasting. The
    other members of Domain Admins and other administration accounts are not read. Point 11.3.2(b) asks for accounts
    used only for administration. A service principal name shows that a service runs under the account: reading its
    absence as evidence that the account serves administration only is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1075',
        Title = 'The built-in Administrator account of the domain has no service principal name (11.3.2(b))',
        Product = 'ad',
        Feature = 'service-principal-names',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1558.003',
        Control = ('eu-2024-2690:11.3.2(b)'),
        Service = 'ActiveDirectory',
        Permission = ('ActiveDirectory:Ldap:domainDNS:ReadProperty', 'ActiveDirectory:Ldap:user:ReadProperty'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    # AD-SPN-12 passes when the built-in Administrator account is not read: the test is skipped instead.
    $adState = Get-MtADDomainState -Categories @('Domain', 'Users')
    if ($null -ne $adState -and @($adState.Users | Where-Object { [string]$_.SID -like '*-500' }).Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'The built-in Administrator account of the domain (relative identifier 500) could not be read, and AD-SPN-12 would pass on nothing.'
        return $null
    }

    Invoke-MtNis2BuiltInCheck -Id 'AD-SPN-12' -Scope 'Domain controllers of other domains, and systems outside the Active Directory domain, are not read.' -Reading 'A pass supports point 11.3.2(b) for the built-in Administrator account of the domain: no service runs under it.'
}
