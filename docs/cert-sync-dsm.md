# Sync certificates automatically from Synology DSM

DSM already renews Let's Encrypt certificates automatically. Instead of having the gate do ACME again, let DSM push the certificate to the gate after renewal.
Script: [`deploy/dsm-push-cert.sh`](../deploy/dsm-push-cert.sh)

```
DSM (auto-renewal) ──daily check, scp only on change──→ MikroTik usb1/gate/cert/ ──auto-loaded within 1 minute──→ turnstile-gate
```

> Why automate: Let's Encrypt certificates are valid for 90 days, and the CA/Browser Forum has also passed a resolution to shorten certificate lifetimes year by year. Manual updates will be forgotten sooner or later.

## 1. Find the certificate to use

Log in to DSM over SSH and switch to root:

```sh
mkdir -p /volume1/scripts/gate-cert && cd /volume1/scripts/gate-cert
# Put dsm-push-cert.sh here
sh dsm-push-cert.sh --list
```

This lists the ID, domains and expiry date of each certificate. If the one you want is not the default certificate, put its ID in `CERT_ID` in the script.

## 2. Create an SSH key

```sh
ssh-keygen -t rsa -b 4096 -f id_gate -N ""
chmod 700 . && chmod 600 id_gate
```

Upload `id_gate.pub` to the router and bind it to `gatecert` (the account is created by [`mikrotik-gate.rsc`](../deploy/mikrotik-gate.rsc)):

```
/user/ssh-keys/import public-key-file=id_gate.pub user=gatecert
```

Once a key is bound, the account can no longer log in with a password. Also check that `ssh` in `/ip/service` allows the NAS IP.

## 3. Edit the script variables

```sh
ROUTER="192.168.88.1"
RUSER="gatecert"
DEST="usb1/gate/cert"
CERT_ID=""          # empty = DSM default certificate
```

## 4. Test manually

```sh
sh dsm-push-cert.sh
```

On success it prints `Pushed subject=CN = ... notAfter=...`; running it again should print `Certificate unchanged`.

## 5. Schedule it

**Control Panel → Task Scheduler → Create → Scheduled Task → User-defined script**

- User: `root` (required to read `/usr/syno/etc/certificate`)
- Schedule: once a day
- Command: `sh /volume1/scripts/gate-cert/dsm-push-cert.sh`
- Settings → Notification: enter the recipient email and select **Send run details only when the script terminates abnormally** (the wording in DSM varies slightly by version; it means "send email only on abnormal termination"). Normally no email is sent; you only get one when a push fails

> **Wildcard certificate**: requesting a `*.your-domain` (example: `*.xxx.myds.me`) wildcard certificate in DSM is recommended. For Synology DDNS domains, you can select wildcard when requesting a Let's Encrypt certificate in DSM; it then uses DNS-01 validation, so **port 80 does not need to be open to the internet**, and this one certificate also covers subdomains added later. Both the gate and `UPSTREAM_SERVER_NAME` work with wildcard certificates directly. A wildcard does not cover the domain itself; use `openssl x509 -in fullchain.pem -noout -ext subjectAltName` to check that both `your-domain` and `*.your-domain` are listed.

## How it works

- DSM's `fullchain.pem` is not used (with dual RSA + ECC certificates it contains only the intermediate and root certificates, not the domain certificate). The script builds its own from `cert.pem + chain.pem`. Before pushing, it checks that the domain certificate and `privkey.pem` are a pair, and does not push if they are not.
- Changes are detected with the SHA-256 of the assembled `fullchain.pem + privkey.pem`; if nothing changed, no connection is made.
- The private key is sent first, then fullchain. The gate uses the modification time of fullchain to decide whether to reload; if loading fails (for example, the two files are temporarily not a pair), it keeps using the old certificate and retries in the next minute.
- The first connection records the router's host key in `known_hosts`; if the host key changes later, the connection is refused.

## Troubleshooting

| Symptom | Action |
|---|---|
| `Permission denied (publickey)` | The key is not bound to `gatecert`, or `/ip/service ssh` does not allow the NAS IP |
| Upload rejected | Add `write` to the policy of the `cert-push` group and try again |
| `Certificate not found` | Check the ID with `--list` and put it in `CERT_ID` |
| scp fails with OpenSSH 9+ | Add `-O` to `scp` to use the legacy protocol |
