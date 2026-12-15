function Test-MtNis2NoReversiblePasswordEncryption {
    <#
    .SYNOPSIS
    Runs AD-PWDPOL-05 as technical evidence for point 11.6.2(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.6.2(b) asks the relevant entities to control the allocation to users and management of secret
    authentication information by a process that ensures the confidentiality of the information. AD-PWDPOL-05
    reads the default domain password policy of the Active Directory domain (pwdProperties) and fails when it
    stores passwords using reversible encryption, which Microsoft documents as essentially the same as storing them
    in plain text. A pass supports the confidentiality part of 11.6.2(b) for the passwords that this policy
    governs. It does not read fine-grained password policies, nor the option of each account, which can also allow
    reversible encryption, nor the process of allocation, nor the advice to personnel.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1020',
        Title = 'The default domain password policy does not store passwords using reversible encryption (11.6.2(b))',
        Product = 'ad',
        Feature = 'password-policy',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'T1556.005',
        Control = ('eu-2024-2690:11.6.2(b)'),
        Service = 'ActiveDirectory',
        Permission = ('ActiveDirectory:Ldap:domainDNS.pwdProperties:ReadProperty'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'AD-PWDPOL-05' -Reading 'A pass supports the confidentiality part of point 11.6.2(b) for the passwords that the default domain password policy governs: the policy does not store them using reversible encryption.'
}
