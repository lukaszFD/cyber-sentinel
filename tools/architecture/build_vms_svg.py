#!/usr/bin/env python3
"""Build docs/assets/cyber_sentinel_vms_flow.svg — VMs and remote access.

The split layout: which virtual machine runs what, how traffic from home and
through Tailscale reaches Cyber Sentinel, how Vault opens after a restart.
Drawn by build_flow_svg.py (same look, same animation); only the content is
here. No addresses, routes, tags or firewall rules: the page is public.

Usage:  python3 tools/architecture/build_vms_svg.py    (from the repo root)
Then:   python3 tools/architecture/check_flow.py        (after zensical build)
"""
import os

import build_flow_svg as f
from build_flow_svg import st

f.OUT = os.path.join(os.path.dirname(f.OUT), "cyber_sentinel_vms_flow.svg")
f.TITLE = "Cyber Sentinel — virtual machines and remote access"
f.W, f.H = 1640, 842

f.BANDS = [
    (24, 48, 250, 262, "plat", "AWAY FROM HOME", 40, 72, "start"),
    (24, 330, 250, 262, "dns", "HOME NETWORK", 40, 354, "start"),
    (24, 612, 250, 206, "ext", "INTERNET", 40, 636, "start"),
    (300, 48, 1316, 770, "db", "ONE INCUS HOST · amd64 or arm64", 324, 72, "start"),
    (324, 84, 300, 230, "plat", "VM · TAILSCALE", 340, 106, "start"),
    (324, 340, 300, 296, "dns", "VM · DNS", 340, 362, "start"),
    (680, 84, 620, 552, "pipe", "VM · CYBER SENTINEL APP", 1284, 106, "end"),
    (1336, 84, 256, 252, "sbx", "VM · VAULT", 1352, 106, "start"),
    (324, 670, 1268, 128, "db", "THE HOST ITSELF", 340, 694, "start"),
]
f.COLOURED_BANDS = {"VM · TAILSCALE", "VM · DNS", "VM · CYBER SENTINEL APP", "VM · VAULT"}
f.FREE_LABELS = []

P = "../"
INFRA = "https://github.com/lukaszFD/cyber-sentinel/tree/main/infrastructure"
f.N = {
    "remote": (44, 124, 210, 66, "plat", ["Phone · laptop", "Tailscale app, any network"], "#remote-access",
               "Your own device away from home, signed in to your private Tailscale network."),
    "tsnet": (44, 216, 210, 66, "ext", ["Tailscale service", "keys · DNS settings", "does not see the traffic"],
              "https://tailscale.com/blog/how-tailscale-works",
              "The coordination service: exchanges public keys and tells devices which DNS server to use."),
    "lan": (44, 376, 210, 66, "dns", ["Home devices", "computers · phones · TV"], "#layouts",
            "Everything on the home network."),
    "router": (44, 496, 210, 66, "ext", ["Router", "gives out the DNS address"], "#layouts",
               "The router tells every home device to use Pi-hole as its DNS server."),
    "inet": (44, 652, 210, 66, "ext", ["Internet", "websites · name servers"], "#layouts", "The public internet."),
    "cti": (44, 734, 210, 66, "api", ["CTI services · Gemini", "VirusTotal · Shodan · …"], P + "ai-pipeline/#steps",
            "The external services n8n asks about a domain or an IP."),
    "gw": (350, 124, 248, 66, "plat", ["Tailscale gateway", "end of the encrypted tunnel"], "#remote-access",
           "Receives the encrypted traffic and passes it on to Pi-hole and Nginx. The only way in from outside."),
    "exit": (350, 216, 248, 66, "plat", ["Exit node", "optional: browse through home"], "#remote-access",
             "When switched on in the app, all traffic of the device leaves through the home connection."),
    "pihole": (350, 380, 248, 62, "dns", ["Pi-hole", "filter · denylist · log"], P + "architecture/#1-dns-capture",
               "Answers DNS for the home network and for remote devices, blocks known-bad domains."),
    "unbound": (350, 470, 248, 62, "dns", ["Unbound", "recursive resolver"], P + "architecture/#1-dns-capture",
                "Resolves recursively, without a third-party resolver."),
    "logproc": (350, 560, 248, 56, "dns", ["dns_log_processor", "pihole.log → database"], P + "architecture/#1-dns-capture",
                "Writes every query and its answer to the database in the app VM."),
    "nginx": (710, 124, 220, 72, "pipe", ["Nginx · TLS", "the only door to the web UIs"],
              P + "secrets-and-tls/#tls-certificates", "Every web UI is reached through Nginx over HTTPS."),
    "n8n": (1040, 124, 230, 72, "pipe", ["n8n", "analyses every new domain"], P + "ai-pipeline/",
            "The workflows: reputation, AI verdict, alerts, blocking."),
    "aiui": (710, 250, 220, 62, "cfg", ["AI Config UI", "settings · verdicts"], P + "architecture/#3-ai-configuration",
             "Settings, prompts, allow-lists and verdicts."),
    "vgate": (1040, 250, 230, 56, "sbx", ["vault-gateway", "stands in for Vault"], "#layouts",
              "Small TCP gateway: answers on the address Vault has in the one-host layout."),
    "pgate": (710, 380, 220, 56, "dns", ["pihole-gateway", "stands in for Pi-hole"], "#layouts",
              "Small TCP gateway: answers on the address Pi-hole has in the one-host layout."),
    "db": (1040, 380, 230, 72, "db", ["PostgreSQL + pgvector", "queries · verdicts · settings"], P + "database/",
           "The only database."),
    "vault": (1360, 124, 208, 72, "sbx", ["HashiCorp Vault", "API keys · passwords · CA"], P + "secrets-and-tls/#secrets",
              "All secrets. This VM has no address on the home network."),
    "unseal": (1360, 250, 208, 62, "sbx", ["Unseal service", "encrypted unseal keys"], INFRA,
               "Opens Vault once after every start."),
    "incus": (350, 708, 250, 72, "db", ["Incus", "runs the VMs,", "starts them after a power cut"], INFRA,
              "The hypervisor. The VMs are described as code in infrastructure/."),
    "intnet": (760, 708, 400, 72, "db", ["Internal network", "exists only inside the host",
                                          "Vault is connected to nothing else"], "#layouts",
               "The network between the VMs. It is not visible from the home network."),
    "key": (1360, 708, 208, 72, "sbx", ["Key for the Vault VM", "in the TPM chip,", "or encrypted on disk"], INFRA,
            "Released to the Vault VM only. Without it the unseal keys in that VM are useless."),
}

f.E = {
    "remote-gw": ("remote", "gw", "plat", "M254 157 H346", False, True, "", None),
    "tsnet-remote": ("tsnet", "remote", "ext", "M149 216 V194", True, True, "", None),
    "tsnet-gw": ("tsnet", "gw", "ext", "M254 249 H336 V176 H346", True, True, "", None),
    "gw-nginx": ("gw", "nginx", "plat", "M598 145 H706", False, True, "HTTPS", (643, 138)),
    "gw-pihole": ("gw", "pihole", "plat", "M598 172 H612 V392 H602", False, True, "", None),
    "gw-exit": ("gw", "exit", "plat", "M474 190 V212", False, False, "", None),
    "exit-inet": ("exit", "inet", "plat", "M420 282 V321 H308 V674 H258", False, True, "", None),
    "router-lan": ("router", "lan", "ext", "M149 496 V446", True, False, "DNS = Pi-hole", (157, 476)),
    "lan-pihole": ("lan", "pihole", "dns", "M254 411 H346", False, True, "", None),
    "lan-nginx": ("lan", "nginx", "pipe", "M254 390 H288 V331 H652 V178 H706", False, True, "HTTPS", (560, 326)),
    "pihole-unbound": ("pihole", "unbound", "dns", "M474 442 V466", False, True, "", None),
    "unbound-inet": ("unbound", "inet", "dns", "M350 501 H316 V698 H258", False, True, "", None),
    "pihole-logproc": ("pihole", "logproc", "dns", "M598 430 H612 V580 H602", True, False, "", None),
    "logproc-db": ("logproc", "db", "dns", "M598 602 H1000 V428 H1036", False, False, "internal network", (800, 595)),
    "nginx-n8n": ("nginx", "n8n", "pipe", "M930 150 H1036", False, True, "", None),
    "nginx-aiui": ("nginx", "aiui", "pipe", "M820 196 V246", False, True, "", None),
    "nginx-vgate": ("nginx", "vgate", "pipe", "M930 168 H966 V278 H1036", False, True, "", None),
    "nginx-pgate": ("nginx", "pgate", "pipe", "M930 184 H948 V396 H934", False, True, "", None),
    "aiui-db": ("aiui", "db", "cfg", "M930 296 H1018 V400 H1036", False, True, "", None),
    "n8n-vgate": ("n8n", "vgate", "sbx", "M1155 196 V246", False, True, "", None),
    "n8n-db": ("n8n", "db", "db", "M1270 170 H1286 V416 H1274", False, True, "", None),
    "n8n-pgate": ("n8n", "pgate", "pipe", "M1040 186 H984 V420 H934", False, False, "", None),
    "pgate-pihole": ("pgate", "pihole", "pipe", "M710 408 H602", False, True, "", None),
    "vgate-vault": ("vgate", "vault", "sbx", "M1270 278 H1318 V160 H1356", False, True, "TLS", (1318, 294)),
    "n8n-cti": ("n8n", "cti", "api", "M1155 124 V114 H664 V653 H288 V767 H258", True, True, "", None),
    "unseal-vault": ("unseal", "vault", "sbx", "M1464 250 V200", False, False, "", None),
    "key-unseal": ("key", "unseal", "sbx", "M1464 708 V316", True, False, "internal network", (1472, 520)),
}
f.LABEL_START = {"router-lan", "key-unseal"}

f.SCENARIOS = [
    {"id": "remote", "title": "DNS away from home", "steps": [
        st(["tsnet-remote", "tsnet-gw"], ["tsnet", "remote", "gw"],
           "Tailscale exchanges the keys and tells the device to use the Pi-hole at home. It never sees the traffic itself."),
        st(["remote-gw"], ["remote", "gw"], "The device asks for a domain. The question travels home in an encrypted tunnel."),
        st(["gw-pihole"], ["gw", "pihole"], "The gateway passes it to Pi-hole: the same filter and denylist as at home."),
        st(["pihole-unbound", "unbound-inet"], ["pihole", "unbound", "inet"], "Not blocked: Unbound finds the address."),
        st(["pihole-logproc", "logproc-db"], ["pihole", "logproc", "db"],
           "The query lands in the database, so Cyber Sentinel analyses remote traffic too."),
    ]},
    {"id": "remoteweb", "title": "Web UIs away from home", "steps": [
        st(["remote-gw"], ["remote", "gw"], "You open n8n or Pi-hole on the phone. Nothing is published on the internet: the tunnel is the way in."),
        st(["gw-nginx"], ["gw", "nginx"], "The gateway passes HTTPS to Nginx, the only door to the web UIs."),
        st(["nginx-n8n", "nginx-aiui"], ["nginx", "n8n", "aiui"], "n8n and the AI Config UI run in the same VM."),
        st(["nginx-pgate", "pgate-pihole", "nginx-vgate", "vgate-vault"], ["nginx", "pgate", "pihole", "vgate", "vault"],
           "Pi-hole and Vault live in other VMs: two small gateways pass the request on over the internal network."),
    ]},
    {"id": "exit", "title": "Exit node", "steps": [
        st(["remote-gw", "gw-exit"], ["remote", "gw", "exit"], "On hotel Wi-Fi you switch on the exit node: all traffic goes home first."),
        st(["exit-inet"], ["exit", "inet"], "It leaves through the home connection. The hotel sees only an encrypted tunnel."),
    ]},
    {"id": "home", "title": "At home", "steps": [
        st(["router-lan"], ["router", "lan"], "The router tells every device to use Pi-hole."),
        st(["lan-pihole"], ["lan", "pihole"], "DNS goes straight to the DNS VM. Tailscale is not involved."),
        st(["lan-nginx"], ["lan", "nginx"], "The web UIs are reached directly as well."),
    ]},
    {"id": "analysis", "title": "Between the VMs", "steps": [
        st(["logproc-db"], ["logproc", "db", "intnet"], "The DNS VM writes every query to the database over the internal network."),
        st(["n8n-db"], ["n8n", "db"], "Every minute n8n takes the next new domain."),
        st(["n8n-vgate", "vgate-vault"], ["n8n", "vgate", "vault"], "It fetches the API keys from Vault over TLS."),
        st(["n8n-cti"], ["n8n", "cti"], "It asks the CTI services and, when needed, Gemini."),
        st(["n8n-pgate", "pgate-pihole"], ["n8n", "pgate", "pihole"],
           "Malicious: the domain goes on Pi-hole's denylist, for home and remote devices at once."),
    ]},
    {"id": "restart", "title": "After a power cut", "steps": [
        st([], ["incus", "gw", "pihole", "vault", "n8n"], "The host starts and Incus starts the four VMs by itself."),
        st([], ["pihole", "unbound", "gw"], "DNS and remote access work first. They do not need Vault."),
        st(["key-unseal"], ["key", "unseal", "intnet"], "The host releases the key, to the Vault VM only."),
        st(["unseal-vault"], ["unseal", "vault"], "It decrypts the unseal keys and Vault opens, without a person."),
        st(["n8n-vgate", "vgate-vault"], ["n8n", "vgate", "vault"], "n8n reads its secrets again and the analysis continues."),
    ]},
]

if __name__ == "__main__":
    f.main()
