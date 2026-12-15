Point 9.2(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities establish the protocols or families of protocols to be adopted, as well as the cryptographic algorithms, cipher strength, cryptographic solutions and usage practices to be approved and required for use.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads, through Azure Resource Graph, the minimum TLS version of storage accounts, Azure SQL servers, Service Bus and Event Hubs namespaces, and the configuration of App Service web apps. The entity declares in `Nis2.MinimumTlsVersion` the oldest TLS version, 1.2 or 1.3, that its Azure services may accept. For each storage account, Azure SQL server, Service Bus namespace, Event Hubs namespace and App Service web app, the test reads the minimum TLS version set on the resource. A resource passes when that version is the declared one or newer, and fails when it is older. It asks for investigation when no minimum version is set on the resource or the test cannot read it, since the service default then applies and the test does not read it. When the configuration of the web apps cannot be read, the test is skipped and says so. Not read: whether a storage account or a web app also accepts plain HTTP (`supportsHttpsTrafficOnly`, `httpsOnly`), the minimum TLS version of the deployment site of a web app (`scmMinTlsVersion`), cipher suites, TLS on other resource types and on custom domains, and the clients that connect.

The test needs no licence; reading needs the Reader role on the subscriptions. The test is skipped until `Nis2.MinimumTlsVersion` names a TLS version.

**What a pass supports.** The Azure services read refuse connections over TLS versions older than the one the entity sets. Which cipher suites they accept, other services and systems outside Azure are not read. This is technical evidence for 9.2(b), within that scope. Resources outside the Azure subscriptions that this connection can read, other resource types, and systems outside Azure are not read.

**Interpretation.** Point 9.2(b) asks that the policy on cryptography establish the protocols to be adopted. The test reads that a minimum TLS version is enforced on Azure services: reading that setting as the protocol the policy adopts is ours, and it does not read the policy itself.

**What a fail means.** At least one resource read accepts a TLS version older than the one in Nis2.MinimumTlsVersion. Read the details under **What Maester found**.

#### Remediation action

Set the minimum TLS version of each resource to the declared version: in the configuration of the storage account, in the networking settings of the Azure SQL server, in the TLS/SSL settings of the web app, and in the configuration of the Service Bus or Event Hubs namespace.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 9.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
