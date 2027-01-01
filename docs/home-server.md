# Let your agent read your home server, without giving it the key

For Proxmox, a NAS, a router or anything else at home that has an API and a certificate of its own.
Your agent asks questions such as "which VMs are down?". mi sends the request with the key, only to
that server, and the agent never sees the key.

Proxmox VE is the example here. Its commands are from [its own manual](https://pve.proxmox.com/pve-docs/pveum.1.html),
read on 30 December 2026. **This guide has not been run on a real Proxmox.** mi's side was run against a
local HTTPS server with a self-signed certificate and a made-up key in a `.env` file. If a step differs on yours,
[tell us](https://github.com/TheRaLabs/mi/issues).

You need [mi](https://github.com/TheRaLabs/mi#quickstart) connected to your agent, on a computer that can reach the server.

## 1. Make a key that can only read

On the Proxmox server, as root:

```bash
pveum user add agent@pve --comment "AI agent, read only"
```

```bash
pveum acl modify / -user agent@pve -role PVEAuditor
```

```bash
pveum user token add agent@pve mi -privsep 1
```

```bash
pveum acl modify / -token 'agent@pve!mi' -role PVEAuditor
```

- **`PVEAuditor`** is Proxmox's read-only role. The token gets it as well as the user, because with
  `-privsep 1` a token can do only what both may do.
- **For less than everything,** use `/vms` in place of `/` in both `acl` commands.
- **The third command shows the token's secret once.** Leave it on the screen for step 3. Don't paste it
  into a chat with your agent.
- **To see what the token may do:** `pveum user token permissions agent@pve mi`.

## 2. Tell mi which certificate is the server's

Proxmox signs its own certificate, so nothing outside your network can vouch for it. You do that once, by
comparing a fingerprint. On the server:

```bash
openssl x509 -noout -fingerprint -sha256 -in /etc/pve/local/pve-ssl.pem
```

If you gave Proxmox a certificate of your own, it is in `/etc/pve/local/pveproxy-ssl.pem` instead.

On your computer, with your server's name or address:

```bash
mi certs add https://pve.lan:8006
```

mi shows the certificate it gets, with the same kind of fingerprint, and sends nothing. **Say yes only if
the two are the same.** mi then accepts that certificate from that server and no other. It also asks to
add the server to `allow_private_hosts`, since mi reaches nothing on a private network until you say so.

## 3. Give mi the key

Proxmox wants the user, the token's name and the secret together. Only the secret is secret, so the rest goes in the
config, as text that mi puts before it:

```bash
mi secrets add pve --api proxmox --auth-prefix 'PVEAPIToken=agent@pve!mi=' --url "GET https://pve.lan:8006/api2/json/" --keychain keychain://mi/pve --store
```

It asks for the value in the terminal and doesn't show it: paste **only the secret** from step 1. `--api proxmox` says that it goes
in the `Authorization` header. `GET` means that mi won't send this key with
anything but a read, whatever the token may do. With no keychain, on a server for example, keep the
value [in a private file](server-without-a-screen.md#2-add-a-key).

## 4. Try it

```bash
mi secrets test pve --url https://pve.lan:8006/api2/json/version
```

It says whether Proxmox accepts the key. Then ask your agent, for example: "Use mi's `call_api` with the
key `pve` to list what runs on my Proxmox, from https://pve.lan:8006/api2/json/cluster/resources". The
request it makes is:

```json
{"method": "GET", "url": "https://pve.lan:8006/api2/json/cluster/resources", "secret": "pve"}
```

No model runs for that, so it works before `mi init`. `mi history --uses pve` lists each request the key
was used for.

## When it stops working

| mi says | What it means | What to do |
|---|---|---|
| `cert_changed` | The server showed another certificate than yours. It was renewed, or something is in between. That server was sent nothing | Compare the new fingerprint as in step 2, and run `mi certs add` again |
| `cert_untrusted` | No certificate is pinned for that exact name and port | Use the address you pinned, or pin this one. `mi certs list` shows them |
| `private_address` | The server isn't in `allow_private_hosts` | `mi certs add` adds it |
| 401 in the answer | Proxmox didn't take the key | `mi secrets list` shows the text before it: check the user, the `!`, the token's name and the last `=`. `mi secrets rotate pve` asks for the secret again |
| 403 in the answer | The token may not read that | Give the role to the user and to the token |

If your server gets a certificate from Let's Encrypt, don't pin it. mi can check that one by itself, and a
pin would stop working at each renewal.

## Other servers

Step 2 is the same for all of them: compare the fingerprint on the device itself, over SSH for example.
For step 3, look up how its API takes a key. `--auth bearer` is the default, and
`--auth header:X-Api-Key` sends the value in a header of that name. `--api home-assistant` and `--api grafana` know
theirs. [How an API takes its key](configuration.md#how-an-api-takes-its-key) has the other ways. If the device can make a read-only key,
use one: that holds whatever mi does.

## What this doesn't do

- **It doesn't keep an agent out of the server by other ways.** An agent with a shell and your SSH key can
  still log in.
- **It opens that server to requests without a key too,** on any port, as `allow_private_hosts` does for
  every host in it. A page that tricks mi's local model could make it ask that server for something a
  visitor on your network may see.
- **mi takes the stored value out of answers as a whole.** That is why the user and the token's name go in
  `--auth-prefix`: with them in the value, an answer that had only the secret would not be caught.
- **mi doesn't look at the dates in a pinned certificate.** You said which one it is, and that is all it checks.
