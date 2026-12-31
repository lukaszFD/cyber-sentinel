# ============================================================
# VMs of the host (incus_vms)
# ============================================================

# ------------------------------------------------------------
# ts (Tailscale), app (Cyber Sentinel), dns (Pi-hole + Unbound), vault
# ------------------------------------------------------------
# eth0: LAN. macvlan (own LAN address, host and VM cannot talk to each
# other) or bridged, per host (host_vm_nictype). Not for vault.
# eth1: internal network, only for VMs with vm_int_ip. Incus drops
# frames from it with another MAC or address.
# ts: rebuilding needs a new Tailscale auth key (04.1).
resource "incus_instance" "vm" {
  for_each = local.vms

  project     = local.project
  name        = each.value.vm_name
  type        = "virtual-machine"
  image       = local.image
  description = each.value.vm_description
  running     = true

  config = merge({
    "limits.cpu"           = tostring(each.value.vm_cpus)
    "limits.memory"        = each.value.vm_memory
    "boot.autostart"       = "true"
    "security.secureboot"  = tostring(each.value.vm_secureboot && local.host.host_vm_secureboot)
    "cloud-init.user-data" = local.user_data[each.key]
    }, local.network_config[each.key] == null ? {} : {
    "cloud-init.network-config" = local.network_config[each.key]
  })

  device {
    name = "root"
    type = "disk"
    properties = {
      path = "/"
      pool = local.pool
      size = each.value.vm_disk_size
    }
  }

  dynamic "device" {
    for_each = each.value.vm_ip == "" ? [] : [1]
    content {
      name = "eth0"
      type = "nic"
      properties = {
        nictype = local.host.host_vm_nictype
        parent  = local.host.host_lan_iface
        hwaddr  = each.value.vm_hwaddr
      }
    }
  }

  dynamic "device" {
    for_each = each.value.vm_int_ip == "" ? [] : [1]
    content {
      name = "eth1"
      type = "nic"
      properties = {
        network                   = local.host.incus_int_network
        hwaddr                    = each.value.vm_int_hwaddr
        "ipv4.address"            = each.value.vm_int_ip
        "security.mac_filtering"  = "true"
        "security.ipv4_filtering" = "true"
      }
    }
  }

  # NoCloud seed: the Debian cloud image has no incus-agent.
  device {
    name = "cloud-init"
    type = "disk"
    properties = {
      source = "cloud-init:config"
    }
  }
}

moved {
  from = incus_instance.ts
  to   = incus_instance.vm["ts_vm"]
}

output "instances" {
  value = { for k, i in incus_instance.vm : i.name => i.status }
}
