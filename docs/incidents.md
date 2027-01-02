# When something is wrong

Start with the check that only reads and changes nothing. It names the broken part:

```bash
ansible/tools/verify_deployment.sh prod
```

Then take the matching section. `<app-ip>` and `<dns-ip>` are the addresses of the two VMs, `<app-host>` is the inventory name such as `rpi5_app`.

## No internet at home

Usually names are not resolved. Pi-hole answers for the whole network.

1. Ask directly: `dig example.org @<dns-ip>`. An answer means that DNS works and the fault is elsewhere.
2. **At home, right now:** enter another DNS server in the router, for example `9.9.9.9`, and reconnect the device. Blocking and logging pause, everything else works.
3. On the DNS VM: `docker ps -a`, then `docker logs --tail 50 pihole` and `docker logs --tail 50 unbound`.
4. `docker restart unbound pihole`. If only signed domains fail, look at the clock (`timedatectl`): DNSSEC needs the right time.
5. Still broken: deploy the DNS VM again, or [restore it](platforms.md#backup-of-the-vms).
6. Put the old DNS server back into the router.

## A website is blocked by mistake

1. In Pi-hole, *Query Log* shows whether a list or the denylist stopped it.
2. An entry with the comment *Cyber Sentinel auto-block*: delete it under *Domains*, then add the domain to the *Allow-list* in AI Config UI. Without that the pipeline may block it again.
3. Blocked by a list: allow the domain in Pi-hole.

## A device asked for a malicious domain

An e-mail names the domain. The device is in Pi-hole's *Query Log* and, for older queries, on the page [*Retro hunt*](ai-pipeline.md#retro-hunt).

1. **Was it blocked?** A blocked query did not reach the domain. Find out what asked for it, without hurry.
2. **Not blocked:** take the device off the network. Do not switch it off, traces in memory would be lost.
3. Look at the other queries of that device around the same time (the database holds UTC). This SQL runs on the application VM (`docker exec -it postgres_db psql -U postgres -d cyber_intelligence`):

    ```sql
    SELECT "timestamp", query_type, domain FROM cyber_sentinel.dns_queries
     WHERE source_ip = '<device>' AND "timestamp" BETWEEN '<from>' AND '<to>'
     ORDER BY "timestamp";
    ```

4. One request by a browser, for example from an advert, is common and mostly harmless. The same domain at regular intervals, or many unknown domains at night, points to malware.
5. Suspicion remains: scan the device or install it again. Change passwords that were typed on it, from another device.

## A key or password has leaked

1. **Switch the old one off first**, at the provider. Only then make a new one. [Accounts and keys](identities.md) says for each one where, and which playbooks bring the new value to the hosts.
2. In a public commit a key is lost, even if the commit is deleted a minute later.
3. Look for use by strangers: the provider's own statistics, and the page *API usage*.
4. **The whole application VM may be in foreign hands:** change everything in its `vault.yml`. The keys of n8n's old runs and of the backups count as leaked as well.

## No new verdicts, or an e-mail from Failure Guard

1. The e-mail names the workflow and the node that failed. In n8n the same is under *Executions*.
2. **Vault is sealed** (`https://vault.<suffix>` asks for a key): run playbook 06.1, it opens Vault. In the split layout Vault normally opens itself after a restart.

    ```bash
    cd ansible && ansible-playbook -i hosts.ini 06_1_initialize_provision_vault.yml --limit <app-host>
    ```

3. **A limit is reached** (HTTP 429, page *API usage*): wait, daily limits start again by themselves.
4. **HTTP 403 "egress denied":** the address is not allowed. The page *API and internet → Internet access* of the AI Config UI lists refused requests and the allowed addresses. If no workflow should call that address, do not allow it; treat it as an intrusion and stop n8n: `docker stop n8n-server`.
5. After the repair publish the workflow in n8n again. Failure Guard does not do that.

## The browser warns about a certificate

1. After a new root CA: import `~/.cyber-sentinel/ca/<app-host>-root-ca.pem` again. The browser may offer no way past the warning for up to 7 days ([why](secrets-and-tls.md#web-protection)).
2. Expired: open Vault as above, then on the application VM `sudo cs-pki-renew --force`. Log: `journalctl -t cs-pki-renew`.

## A VM or the disk is broken

| What is lost | Way back |
|---|---|
| one table, a wrong change in the database | [database dump](database.md#backup-and-restore), kept for 7 days |
| one VM | [backup of the VMs](platforms.md#backup-of-the-vms), kept for 7 nights |
| the host | new system, `infrastructure/deploy.sh`, then the backup disk; its key is in the password manager |
| host and backup disk | [build everything new](deployment.md); collected data is gone, the settings in the repository and in `vault.yml` are not |

Before a restore, copy what is still readable. A restore replaces the present state for good.

## Afterwards

Write an issue with the time, the cause and what would have shown it earlier. If this page was wrong or a step was missing, correct it in the same pull request.
