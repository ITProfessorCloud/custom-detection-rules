# Microsoft Entra ID: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## NRT Authentication Methods Changed for VIP Users

`nrt-authentication-methods-changed-for-vip-users.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/NRT_AuthenticationMethodsChangedforVIPUsers.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.
- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because it uses let, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## NRT First access credential added to Application or Service Principal where no credential was present

`nrt-first-access-credential-added-to-application-or-service-prin.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/nrt_FirstAppOrServicePrincipalCredential.yaml)

- If creating it fails with a vague 400 error, the cause is usually tostring() on a dynamic column. Choose Every hour below and try again.

## NRT Modified domain federation trust settings

`nrt-modified-domain-federation-trust-settings.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/NRT_ADFSDomainTrustMods.yaml)

- If creating it fails with a vague 400 error, the cause is usually tostring() on a dynamic column. Choose Every hour below and try again.

## NRT New access credential added to Application or Service Principal

`nrt-new-access-credential-added-to-application-or-service-princi.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/NRT_NewAppOrServicePrincipalCredential.yaml)

- If creating it fails with a vague 400 error, the cause is usually tostring() on a dynamic column. Choose Every hour below and try again.

## NRT PIM Elevation Request Rejected

`nrt-pim-elevation-request-rejected.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/NRT_PIMElevationRequestRejected.yaml)

- If creating it fails with a vague 400 error, the cause is usually tostring() on a dynamic column. Choose Every hour below and try again.

## NRT Privileged Role Assigned Outside PIM

`nrt-privileged-role-assigned-outside-pim.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/NRT_PrivlegedRoleAssignedOutsidePIM.yaml)

- If creating it fails with a vague 400 error, the cause is usually tostring() on a dynamic column. Choose Every hour below and try again.

## NRT User added to Microsoft Entra ID Privileged Groups

`nrt-user-added-to-microsoft-entra-id-privileged-groups.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/NRT_UseraddedtoPrivilgedGroups.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because it uses let, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## Password spray attack against Microsoft Entra ID Seamless SSO

`password-spray-attack-against-microsoft-entra-id-seamless-sso.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/SeamlessSSOPasswordSpray.yaml)

- UserPrincipalName (mapped as the alert’s user) is built with make_set or make_list, so it holds a list such as ["a","b"], not one value. An entity needs one value, so that user most likely won’t show on the alert (it didn’t in Sentinel either). To fix it, map a column that holds one user, or add it to the summarize’s “by” so each row has one.
