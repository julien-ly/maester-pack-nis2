Point 6.8.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities keep systems that are critical to the relevant entities operation or to safety in secured zones.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads, through Azure Resource Graph, the Azure resources that carry the tag, their public network access and firewall settings, their private endpoints, and the public IP addresses of the network interfaces of virtual machines. The entity declares in `Nis2.CriticalResourceTag` the tag, as Name=Value, that marks its critical Azure resources. For each tagged resource, the test reads whether it has public network access of its own. A resource passes when its public network access is `Disabled`, and a virtual machine passes when none of its network interfaces has a public IP address of its own. A resource fails when its network rules allow all networks (`networkAcls` with the default action `Allow`), or when a virtual machine has a public IP address. It asks for investigation when public access is limited to selected networks or addresses, which the test cannot compare with the zone the entity means, when the resource is secured by a network security perimeter, whose rules it does not read, when public access is enabled on a type whose firewall rules it does not read, such as Azure SQL, or when the resource type exposes neither setting. Private endpoints are counted and reported, not required. Not read: public load balancers, Application Gateway, Front Door, Azure Bastion and NAT rules that can publish a resource without a public address of its own, the rules of network security perimeters, network security groups, Azure Firewall and the address ranges of a firewall.

The test needs no licence; reading needs the Reader role on the subscriptions. The test is skipped until `Nis2.CriticalResourceTag` names the tag of critical resources.

**What a pass supports.** The Azure resources that the entity tags as critical have no public network access of their own: no public IP address on a virtual machine, and public network access disabled on the other resources. Which resources are critical, the zones inside Azure, what reaches the private endpoints, and what publishes a resource through another service, such as a load balancer or a gateway, are not read. This is technical evidence for 6.8.2(c), within that scope. Resources outside the Azure subscriptions that this connection can read, resources without the tag, and systems outside Azure are not read.

**Interpretation.** Point 6.8.2(c) asks that critical systems be kept in secured zones. The test reads that tagged resources have no public network access of their own: reading that as a secured zone is ours, and it does not show how the zone is separated inside the network.

**What a fail means.** At least one tagged resource accepts connections from all public networks, or a tagged virtual machine has a public IP address of its own. Read the details under **What Maester found**.

#### Remediation action

Disable public network access on each tagged resource and reach it through private endpoints, or remove the public IP addresses of tagged virtual machines and reach them through Azure Bastion or a VPN.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.8.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
