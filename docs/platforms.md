---
hide:
  - toc
---

# Platforms and VMs

Cyber Sentinel is **one code base for two processor architectures**: `amd64` (x86, e.g. a ZimaBoard 2 or a Proxmox VM) and `arm64` (Raspberry Pi 5). There is no separate branch, compose file or image list per architecture. What differs between hosts is a variable in the inventory.

There are two independent choices:

| Choice | Options | Set by |
|---|---|---|
| Processor | `amd64` or `arm64` | detected on the host, nothing to set |
| Layout | everything on one host, or split into virtual machines | `cs_roles` in `ansible/hosts.ini` |

Both layouts run on both architectures.

## How the machines work together

![Cyber Sentinel — virtual machines and remote access](assets/cyber_sentinel_vms_flow.svg){ width="900" }

The diagram plays by itself. Pick a scenario to follow one flow, hover a box to see its connections, click it for the details. What happens to a domain inside n8n is on the [Architecture](architecture.md) page. (Source: `tools/architecture/build_vms_svg.py`.)

### Remote access

Tailscale is the only way in from outside, and it needs no open port on the router. A phone or laptop away from home uses the same Pi-hole and the same web UIs as at home, through an encrypted tunnel that ends in a VM of its own. That VM forwards traffic and holds no Cyber Sentinel data. It is set up by [`infrastructure/`](https://github.com/lukaszFD/cyber-sentinel/tree/main/infrastructure).

## Why one code base is enough

| Part | How it handles both |
|---|---|
| Registry images | pinned in `group_vars/all/images.yml` by the digest of the **multi-architecture index**; Docker picks the right variant |
| Self-built images (`postgres_db`, `ai-config-ui`, `dns_log_processor`) | built on the target host from the same Dockerfiles |
| Docker Engine | playbook 03 maps the host's architecture to the package repository |
| Fan control | playbook 03 runs it on a Raspberry Pi only |
| Database, workflows, TLS, settings | no difference |

!!! warning "Updating an image"
    Copy the digest of the index, not of one platform, and check that it lists `linux/amd64` **and** `linux/arm64`:

    ```bash
    docker buildx imagetools inspect <repo>:<tag>
    ```

    A digest of a single platform works on one of the two and fails on the other with `exec format error`.

## Layouts

=== "One host"

    The default: `cs_roles: [dns, app, vault]`. One machine runs the whole [Docker Compose](docker-compose.md) stack. Used by UAT and dev.

    ```mermaid
    flowchart LR
      LAN((LAN)) -->|DNS| P
      LAN -->|HTTPS| X
      subgraph H["One host, amd64 or arm64"]
        P[Pi-hole] --> U[Unbound]
        P -.log.-> D[dns_log_processor] --> DB[(PostgreSQL)]
        X[Nginx] --> N[n8n]
        X --> A[AI Config UI]
        N --> DB
        N --> V[Vault]
      end
    ```

=== "Split into VMs"

    One role per virtual machine. Used by production. The parts are separated from each other by the hypervisor and a firewall each, and restart on their own.

    ```mermaid
    flowchart LR
      LAN((LAN)) -->|DNS| P
      LAN -->|HTTPS| X
      subgraph H["Incus host, amd64 or arm64"]
        subgraph D1["VM: dns"]
          P[Pi-hole] --> U[Unbound]
          P -.log.-> D[dns_log_processor]
        end
        subgraph A1["VM: app"]
          X[Nginx] --> N[n8n]
          X --> A[AI Config UI]
          N --> DB[(PostgreSQL)]
        end
        subgraph V1["VM: vault"]
          V[Vault]
        end
        D -->|internal network| DB
        N -->|internal network, TLS| V
      end
    ```

| Role | Runs |
|---|---|
| `dns` | Unbound, Pi-hole, `dns_log_processor` |
| `app` | PostgreSQL, n8n, AI Config UI, Nginx, and an Unbound for its own lookups |
| `vault` | HashiCorp Vault as a container of this stack |

In the split layout no host has the role `vault`: Vault is installed in a VM of its own, which has no address on the LAN. On the `app` host two small TCP gateways (`pihole-gateway`, `vault-gateway`) answer on the addresses Pi-hole and Vault have in the one-host layout. Workflows, credentials and playbooks are therefore identical in both.

## Which part does what

| Folder | Responsible for |
|---|---|
| `infrastructure/` | the machine and its VMs: Incus, virtual machines, networks, the Vault VM, remote access |
| `ansible/` | everything inside the `dns` and `app` VMs, or the whole stack on one host |

The one-host layout needs only `ansible/`.

## Differences between the hosts

| | ZimaBoard 2 (`amd64`) | Raspberry Pi 5 (`arm64`) |
|---|---|---|
| Environment | `vm-zima`, suffix `.zima` | `rpi5-prod`, suffix `.prod` |
| Use | spare | production |
| Kernel | Debian's own | the 4 KB page variant (`kernel8.img`); the default one of the Pi 5 uses 16 KB pages |
| Vault after a restart | opens itself (key in the TPM 2.0 chip) | opens itself (no TPM on the board) |

The last two rows are handled by `infrastructure/`.

## Deploying the split layout

1. **Create the host and the VMs** with `INCUS_HOST=<host> infrastructure/deploy.sh` ([step 1 of the deployment](deployment.md#step-1-the-machine-and-its-vms)). It also installs Vault, but does not initialise it.
2. **Inventory:** two hosts in one group, each with its role.

    ```ini title="ansible/hosts.ini"
    [my-env]
    my_app ansible_user=admin domain_suffix=example cs_roles="['app']" cs_dns_host=my_dns
    my_dns ansible_user=admin domain_suffix=example cs_roles="['dns']"
    ```

    Add the group to `[all_servers:children]` as well.

    The address of each host goes into `ansible/host_vars/<host>/local.yml`, which git ignores:

    ```yaml
    ansible_host: 192.0.2.44
    ```

3. **Variables:** each host has its own encrypted `ansible/host_vars/<host>/vault.yml`. On top of the [usual keys](secrets-and-tls.md#secrets):

    | Key | Host | Value |
    |---|---|---|
    | `cs_int_ip` | both | own address on the network between the VMs |
    | `cs_dns_upstream` | app | address of the `dns` host there |
    | `cs_vault_upstream` | app | address of the Vault VM there |
    | `cs_vault_ca_file` | app | certificate of that Vault, a path on the control machine |
    | `postgres_host` | dns | address of the `app` host there |

4. **Deploy both hosts together.** The `dns` host writes to the database on the `app` host.

    ```bash
    cd ansible
    ansible-playbook 00_main.yml --limit my-env
    ```

5. **Keep the Vault keys** from the first run in `host_vars/<app host>/vault.yml` ([why](secrets-and-tls.md#secrets)).

!!! note "If Vault was already initialised"
    When the keys were created before the first deployment, 06.1 stops because n8n has no Vault token yet. Run the two playbooks once for the `app` host only, then `00_main.yml` again:

    ```bash
    ansible-playbook 06_1_initialize_provision_vault.yml 06_2_n8n_bootstrap.yml --limit my_app -e n8n_vault_token_mint=true
    ```

Workflows are imported switched off, except Failure Guard. Publish them in n8n on **one** environment only: two environments share the same API quotas.

## Moving between architectures

A PostgreSQL dump (`pg_dump -Fc`) made on one architecture restores on the other, so data moves both ways. Do not copy the Docker volume of PostgreSQL between `amd64` and `arm64`: its files are only valid on the architecture that wrote them.

Not part of the dump, so move them separately: Pi-hole's lists (Teleporter export) and the secrets, which come from `host_vars`.
