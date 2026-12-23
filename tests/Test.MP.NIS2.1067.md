Point 6.8.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities keep systems that are critical to the relevant entities operation or to safety in secured zones.

Nis2.CriticalResourceTag identifies critical Azure resources by Name=Value. Azure Resource Graph supplies their public network settings. Disabled passes and a default rule allowing all networks fails. Other settings, including selected networks and security perimeters, need investigation. For a virtual machine, compare every interface it names with the interfaces and IP configurations returned. A public IP address fails the test. Missing interfaces or incomplete configurations require investigation. Private endpoints are counted. The test excludes indirect exposure through gateways, public load balancers, Front Door, Bastion and NAT rules, as well as security groups, firewall address ranges and perimeter rules.

The test needs no licence; reading needs the Reader role on the subscriptions. The test is skipped until `Nis2.CriticalResourceTag` names the tag of critical resources. The tag name ignores case. Its value is case-sensitive and can include `/` or `&`.

**What a pass supports.** A pass supports point 6.8.2(c) for resources tagged with Nis2.CriticalResourceTag. None shows public network access of its own. It does not cover untagged resources or systems outside Azure. The result covers only the Azure resources this connection can read. With Reader on one resource group, even a visible subscription can return only part of its inventory. Azure Resource Graph errors 401 and 403 skip the test. Other errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 6.8.2(c) asks that critical systems be kept in secured zones. The test reads that tagged resources have no public network access of their own: reading that as a secured zone is ours, and it does not show how the zone is separated inside the network.

**What a fail means.** At least one tagged resource accepts connections from all public networks, or a tagged virtual machine has a public IP address of its own. Read the details under **What Maester found**.

#### Remediation action

Disable public network access on each tagged resource and reach it through private endpoints, or remove the public IP addresses of tagged virtual machines and reach them through Azure Bastion or a VPN.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.8.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Azure Resource Graph permissions](https://learn.microsoft.com/azure/governance/resource-graph/overview#permissions-in-azure-resource-graph)

<!--- Results --->
%TestResult%
