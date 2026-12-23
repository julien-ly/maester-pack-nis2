function Test-MtNis2MailAuthenticationStandards {
    <#
    .SYNOPSIS
    Runs CIS.M365.2.1.8, CIS.M365.2.1.9 and CIS.M365.2.1.10 as technical evidence for point 6.7.2(k) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.7.2(k) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities adopt an
    implementation plan for the deployment of internationally agreed and interoperable modern e-mail communications
    standards, and measures to accelerate it. This test requires all of its checks. `CIS.M365.2.1.8` passes when
    each custom accepted domain, the initial domain left out, publishes an SPF record that ends in a hard or soft
    fail; `CIS.M365.2.1.9`, when DKIM signing is on for the accepted domains. For sending domains, including
    the initial domain, `CIS.M365.2.1.10` requires a valid DMARC policy of quarantine or reject covering all
    messages and an aggregate report address (`rua`). CIS v7 also requires a forensic report address (`ruf`).
    CIS v8 makes it optional. DNS lookups need `Resolve-DnsName` on Windows, or DnsClient-PS elsewhere; without
    them, the checks are skipped. Three internationally agreed e-mail authentication standards are deployed for the
    domains of the tenant. MTA-STS, DANE and DNSSEC are not read. The point asks for an implementation plan and for
    measures to accelerate deployment; the checks read what is deployed. Reading the state of deployment as evidence
    for the plan is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1032',
        Title = 'SPF, DKIM and DMARC are deployed for the accepted domains (6.7.2(k))',
        Product = 'defender',
        RelatedProduct = 'exchange',
        Feature = 'email-authentication',
        Area = 'email-protection',
        ResourceType = 'Domain',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1566', 'T1684.002'),
        Control = ('eu-2024-2690:6.7.2(k)'),
        Service = 'ExchangeOnline',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.2.1.8', 'CIS.M365.2.1.9', 'CIS.M365.2.1.10' -Scope 'The checks cover the accepted domains of this Microsoft 365 tenant.' -Reading 'A pass supports point 6.7.2(k) for the deployment of SPF, DKIM and DMARC. For sending domains, CIS v7 requires both aggregate and forensic DMARC report addresses. CIS v8 requires an aggregate report address and makes the forensic address optional. When Maester supports ParkedDomains, the checks require restrictive SPF, no DKIM records on either selector and DMARC reject for listed domains within their scope. DNS failures can look like missing records. Check the resolver before changing records, especially after a DKIM timeout. On Linux and macOS a server failure can leave an empty answer. Maester 3.1 retries some DMARC lookups.'
}
