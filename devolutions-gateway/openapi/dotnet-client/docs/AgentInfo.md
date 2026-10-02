# Devolutions.Gateway.Client.Model.AgentInfo

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**AgentId** | **Guid** | Stable Agent identity. | 
**Domains** | [**List&lt;AgentDomainAdvertisement&gt;**](AgentDomainAdvertisement.md) | Domain routes currently advertised by the Agent. | [optional] 
**EnrollmentJti** | **Guid** | Enrollment token identity that created this Agent. |
**LastSeen** | **DateTime?** | Time of the Agent&#39;s last heartbeat. | [optional] 
**ManagementProtocolVersion** | **int?** | Negotiated Agent management protocol version, or null for a legacy/offline connection. | [optional]
**Name** | **string** | Unique management name assigned during enrollment. | 
**Status** | **AgentStatus** |  | 
**Subnets** | **List&lt;string&gt;** | Subnet routes currently advertised by the Agent. | [optional] 

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)

