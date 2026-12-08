# Samsung Knox Asset Intelligence: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Samsung Knox - Application Privilege Escalation or Change Events

`samsung-knox-application-privilege-escalation-or-change-events.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Samsung%20Knox%20Asset%20Intelligence/Analytic%20Rules/SamsungKnoxApplicationPrivilegeEscalationOrChange.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Samsung_Knox_Process_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## Samsung Knox - Mobile Device Boot Compromise Events

`samsung-knox-mobile-device-boot-compromise-events.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Samsung%20Knox%20Asset%20Intelligence/Analytic%20Rules/SamsungKnoxMobileDeviceBootCompromise.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Samsung_Knox_System_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## Samsung Knox - Password Lockout Events

`samsung-knox-password-lockout-events.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Samsung%20Knox%20Asset%20Intelligence/Analytic%20Rules/SamsungKnoxPasswordLockout.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Samsung_Knox_User_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## Samsung Knox - Peripheral Access  Detection with Camera Events

`samsung-knox-peripheral-access-detection-with-camera-events.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Samsung%20Knox%20Asset%20Intelligence/Analytic%20Rules/SamsungKnoxPeripheralAccessDetectionWithCamera.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Samsung_Knox_System_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## Samsung Knox - Peripheral Access  Detection with Mic Events

`samsung-knox-peripheral-access-detection-with-mic-events.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Samsung%20Knox%20Asset%20Intelligence/Analytic%20Rules/SamsungKnoxPeripheralAccessDetectionWithMic.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Samsung_Knox_System_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## Samsung Knox - Security Log Full Events

`samsung-knox-security-log-full-events.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Samsung%20Knox%20Asset%20Intelligence/Analytic%20Rules/SamsungKnoxSecurityLogFull.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Samsung_Knox_Audit_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## Samsung Knox - Suspicious URL Accessed Events

`samsung-knox-suspicious-url-accessed-events.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Samsung%20Knox%20Asset%20Intelligence/Analytic%20Rules/SamsungKnoxSuspiciousURLs.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Samsung_Knox_User_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
