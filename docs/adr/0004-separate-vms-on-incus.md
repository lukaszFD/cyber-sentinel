# 0004: Separate VMs on Incus

**Status:** Accepted · **Decided:** 2026-12-31, v3.0.0 · **Recorded:** 2026-12-31

## Context

All containers shared one system. DNS for the whole house, remote access and the keys to Vault depended on the same machine state as n8n and the database. Every update of the application could stop the internet at home.

## Decision

One host runs four VMs on Incus: DNS, remote access, the application and Vault. OpenTofu creates the VMs, Ansible sets up what is inside. The same code builds amd64 and arm64.

## Consequences

- An update or a crash of the application does not stop DNS or remote access.
- Vault has a system of its own, so a break-in to the application does not give access to its files.
- One VM can be backed up, restored or built again without the others.
- Four systems need memory and updates, and a deployment has two stages: infrastructure and application.

## Alternatives

- **One system with containers only:** the least memory, but one kernel and one point of failure.
- **System containers instead of VMs:** lighter, but they share the kernel of the host, which is a weaker border around Vault.
- **Proxmox:** a full platform with a panel, but it has no official arm64 version for the Raspberry Pi.
