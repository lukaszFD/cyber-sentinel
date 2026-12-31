# ============================================================
# Cyber Sentinel infrastructure — the VMs of one Incus host (OpenTofu, lxc/incus)
# ============================================================
# OpenTofu owns what lives INSIDE the Incus project: the VMs (CPU,
# RAM, disk, NIC, cloud-init user and key). Ansible owns the rest:
#   - 00_1_bootstrap_host.yml: Incus itself, storage pool, API, the
#     project, the VM image, the client certificate, firewall
#   - 00_main.yml: everything inside the VMs
#
# Settings come from the Ansible host_vars (yamldecode): main.yml
# (sizing, pinned image; committed) merged with local.yml (site
# values; gitignored) for the host and every VM in incus_vms.
#
# Credentials: an Incus client certificate restricted to the project,
# created and trusted by 00_1_bootstrap_host.yml in incus_client_dir
# on this machine (outside the repo). Nothing secret is read here.
# ============================================================

variable "incus_host" {
  description = "Inventory name of the Incus host (host_vars/<name>). tf.sh sets it from INCUS_HOST."
  type        = string
}

locals {
  hv     = "${path.module}/../../ansible/host_vars"
  common = yamldecode(file("${path.module}/../../ansible/group_vars/all/all_servers.yml"))
  host = merge(
    yamldecode(file("${local.hv}/${var.incus_host}/main.yml")),
    yamldecode(file("${local.hv}/${var.incus_host}/local.yml")),
  )
  # main.yml (sizing, committed) + local.yml (site values, gitignored).
  vms = { for k in local.host.incus_vms : k => merge(
    { vm_ip = "", vm_gateway = "", vm_prefix = 24, vm_dns = [], vm_int_ip = "" },
    try(yamldecode(file("${local.hv}/${k}/main.yml")), {}),
    yamldecode(file("${local.hv}/${k}/local.yml")),
    # Addresses of the VM on this host (00_0_site.yml).
    local.host.vm_site[k],
  ) }

  project = local.host.incus_project
  pool    = local.host.incus_pool_name
  # Imported by 00_1_bootstrap_host.yml from the pinned Debian release.
  image = "debian-13-genericcloud-${local.common.debian_release}"

  # Minimal cloud-init: one admin user with the SSH key, nothing else.
  # Everything after first boot is Ansible's job.
  user_data = { for k, vm in local.vms : k => join("\n", [
    "#cloud-config",
    yamlencode({
      hostname        = vm.vm_name
      ssh_pwauth      = false
      disable_root    = true
      package_update  = false
      package_upgrade = false
      users = [{
        name        = vm.vm_user
        groups      = ["sudo"]
        shell       = "/bin/bash"
        sudo        = "ALL=(ALL) NOPASSWD:ALL"
        lock_passwd = true
        ssh_authorized_keys = concat(
          [trimspace(file(pathexpand("${vm.vm_ssh_key_file}.pub")))],
          [for f in try(vm.vm_ssh_extra_key_files, []) : trimspace(file(pathexpand(f)))],
        )
      }]
    }),
  ]) }

  # Static addresses (vm_gateway / vm_int_ip set in local.yml); without
  # vm_gateway the LAN NIC uses DHCP (reservation in the router). A VM
  # with only vm_int_ip has no LAN NIC and leaves through the host.
  network_config = { for k, vm in local.vms : k => (
    vm.vm_ip == "" ? yamlencode({
      version = 2
      ethernets = {
        int = {
          match       = { macaddress = vm.vm_int_hwaddr }
          dhcp4       = false
          addresses   = ["${vm.vm_int_ip}/${local.host.int_prefix}"]
          routes      = [{ to = "default", via = local.host.int_gateway }]
          nameservers = { addresses = [local.host.int_gateway] }
        }
      }
      }) : vm.vm_gateway == "" ? null : yamlencode({
      version = 2
      ethernets = merge({
        lan = {
          match       = { macaddress = vm.vm_hwaddr }
          dhcp4       = false
          addresses   = ["${vm.vm_ip}/${vm.vm_prefix}"]
          routes      = [{ to = "default", via = vm.vm_gateway }]
          nameservers = { addresses = length(vm.vm_dns) > 0 ? vm.vm_dns : [vm.vm_gateway] }
        }
        }, vm.vm_int_ip == "" ? {} : {
        int = {
          match     = { macaddress = vm.vm_int_hwaddr }
          dhcp4     = false
          addresses = ["${vm.vm_int_ip}/${local.host.int_prefix}"]
        }
      })
    })
  ) }
}

provider "incus" {
  # Client config dir written by 00_1_bootstrap_host.yml: config.yml
  # (remote + project), client.crt/key, servercerts/<remote>.crt.
  config_dir                   = pathexpand(local.host.incus_client_dir)
  default_remote               = local.host.incus_remote_name
  generate_client_certificates = false
  accept_remote_certificate    = false
}
