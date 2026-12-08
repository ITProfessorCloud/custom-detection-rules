# VMWareESXi

14 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/VMWareESXi/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| VMware ESXi - Dormant VM started | Medium | every hour | [`vmware-esxi-dormant-vm-started.json`](vmware-esxi-dormant-vm-started.json) |
| VMware ESXi - Low patch disk space | Medium | every hour | [`vmware-esxi-low-patch-disk-space.json`](vmware-esxi-low-patch-disk-space.json) |
| VMware ESXi - Low temp directory space | Medium | every hour | [`vmware-esxi-low-temp-directory-space.json`](vmware-esxi-low-temp-directory-space.json) |
| VMware ESXi - Multiple Failed Shell Login via SSH | Medium | every 10 minutes | [`vmware-esxi-multiple-failed-shell-login-via-ssh.json`](vmware-esxi-multiple-failed-shell-login-via-ssh.json) |
| VMware ESXi - Multiple new VMs started | Medium | every hour | [`vmware-esxi-multiple-new-vms-started.json`](vmware-esxi-multiple-new-vms-started.json) |
| VMware ESXi - Multiple VMs stopped | Medium | every hour | [`vmware-esxi-multiple-vms-stopped.json`](vmware-esxi-multiple-vms-stopped.json) |
| VMware ESXi - New VM started | Medium | every hour | [`vmware-esxi-new-vm-started.json`](vmware-esxi-new-vm-started.json) |
| VMware ESXi - Root impersonation | Medium | every hour | [`vmware-esxi-root-impersonation.json`](vmware-esxi-root-impersonation.json) |
| VMware ESXi - Root login | High | every hour | [`vmware-esxi-root-login.json`](vmware-esxi-root-login.json) |
| VMware ESXi - Root password changed | High | every 10 minutes | [`vmware-esxi-root-password-changed.json`](vmware-esxi-root-password-changed.json) |
| VMware ESXi - Shared or stolen root account | High | every hour | [`vmware-esxi-shared-or-stolen-root-account.json`](vmware-esxi-shared-or-stolen-root-account.json) |
| VMware ESXi - SSH Enable on ESXi Host | High | every 10 minutes | [`vmware-esxi-ssh-enable-on-esxi-host.json`](vmware-esxi-ssh-enable-on-esxi-host.json) |
| VMware ESXi - Unexpected disk image | Medium | every hour | [`vmware-esxi-unexpected-disk-image.json`](vmware-esxi-unexpected-disk-image.json) |
| VMware ESXi - VM stopped | Medium | every hour | [`vmware-esxi-vm-stopped.json`](vmware-esxi-vm-stopped.json) |
