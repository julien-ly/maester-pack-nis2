function Test-MtNis2DomainControllerSmbV1Off {
    <#
    .SYNOPSIS
    Runs AD-DC-02 as technical evidence for point 6.7.2(f) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.7.2(f) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities explicitly
    forbid or deactivate unneeded connections and services. AD-DC-02 reads the SMB server configuration of each
    domain controller over PowerShell remoting (`MSFT_SmbServerConfiguration`) and passes when `EnableSMB1Protocol`
    is false on all those that answer. The SMBv1 protocol, which Microsoft has deprecated, is off on the domain
    controllers that answered. Member servers, workstations and the SMBv1 client are not read; a domain controller
    that does not answer is not counted. The point leaves to the entity which connections and services it does not
    need. The check reads one that the guidance of Microsoft names: reading it in place of the entity's decision is
    ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1053',
        Title = 'SMBv1 is disabled on every domain controller that answers over PowerShell remoting (6.7.2(f))',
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

    Invoke-MtNis2BuiltInCheck -Id 'AD-DC-02' -Scope 'Domain controllers of other domains, and systems outside the Active Directory domain, are not read.' -Reading 'A pass supports point 6.7.2(f) for one service of the domain controllers: SMBv1 is off on all those that answered.'
}
