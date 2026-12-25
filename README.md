# tailscale-forwardauth

ForwardAuth provider for Tailscale: lets [Traefik](https://traefik.io) open
each service only to the devices that your tailnet's own access rules allow.
It works with [NetBird](#netbird) too.

1. Someone opens `https://tv.example.com` on a device in the tailnet.
2. Before Traefik passes the request on, it asks this helper.
3. The helper asks the Tailscale daemon on the same host whose address the
   request came from, and what the policy grants that device.
4. If a rule names `tv.example.com`, the request goes through. Otherwise the
   visitor gets a short refusal.

Nobody signs in a second time and there are no cookies or redirects, so apps
on phones and televisions work as well as browsers. The rules stay in one
place, the policy file of Tailscale or [Headscale](https://headscale.net), and
a change there applies within seconds.

It decides who may open a service, not what they may do in it. Keep each
service's own sign-in.

## Rules

A rule is a [grant](https://tailscale.com/docs/features/access-control/grants)
with an app capability, from the people or devices it is for to the host that
runs Traefik:

```jsonc
"grants": [
	// Everyone may reach Traefik itself.
	{ "src": ["autogroup:member"], "dst": ["tag:server"], "ip": ["tcp:443"] },

	{ "src": ["group:users"],  "dst": ["tag:server"], "app": { "example.com/cap/services": [{ "hosts": ["tv", "read"] }] } },
	{ "src": ["group:admins"], "dst": ["tag:server"], "app": { "example.com/cap/services": [{ "hosts": ["*"] }] } },
],
```

The capability's name is yours to choose, under a domain you own. `hosts` is a
list of:

| Entry | Allows |
|-------|--------|
| `tv` | `tv.` followed by `FORWARDAUTH_DOMAIN` |
| `wiki.example.org` | exactly that name |
| `*` | every host |

A device that several rules match may open the hosts of all of them. Tagged
devices work like people's.

The helper remembers what a device may open for 5 seconds
(`FORWARDAUTH_CACHE_TTL`), because one page makes many requests. So a device
whose access is taken away keeps it that much longer after the host has the
new policy. Traefik asks only when a request starts: a stream or WebSocket that
is already open goes on.

## Setup

**1. The host** runs Tailscale and Traefik. Traefik must see each visitor's
own tailnet address. If something in between replaces it, such as Docker's
userland proxy, the visitor is refused.

If systemd runs `tailscaled`, keep its socket's directory when it restarts.
By default systemd replaces the directory, and the container would keep the
old, empty one until it is restarted too:

```ini
# systemctl edit tailscaled
[Service]
RuntimeDirectoryPreserve=yes
```

**2. This helper** runs beside Traefik:
[`compose.example.yaml`](compose.example.yaml).

**3. Traefik** asks it through a middleware, here in a file for the file
provider:

```yaml
http:
  middlewares:
    tailscale:
      forwardAuth:
        address: http://tailscale-forwardauth:8080/auth
        trustForwardHeader: false
```

Set `trustForwardHeader` to `false` rather than leaving it out: it makes
Traefik drop any address or host name the visitor claims.

**4. Each service's router** names the middleware:

```yaml
traefik.http.routers.tv.middlewares: tailscale@file
```

A router without it is not checked, so consider setting it for a whole entry
point (`--entrypoints.websecure.http.middlewares=tailscale@file`).

## NetBird

With NetBird, the helper decides by the groups a device is in, and asks the
NetBird server for them. NetBird's rules cannot say which host names a group
may open, so a file beside the helper does, in the same form as above:

```json
{
	"family": { "hosts": ["tv", "read"] },
	"admins": { "hosts": ["*"] }
}
```

A group that is not in the file opens nothing. The helper does not start with a
mistake in it, and reads it only then.

1. In NetBird, a rule that lets the groups reach port 443 of the host that runs
   Traefik.
2. Under **Team → Service Users**, a user with the role *Auditor*, which can only
   read, and an access token for it. NetBird's tokens last a year at most: write
   the new one to the same file in time, which needs no restart.
3. The helper's settings, in place of those for Tailscale. It needs no access to
   the host:

   ```yaml
   environment:
     FORWARDAUTH_NETBIRD_URL: https://netbird.example.com
     FORWARDAUTH_NETBIRD_TOKEN_FILE: /run/secrets/netbird-token
     FORWARDAUTH_NETBIRD_RULES_FILE: /etc/forwardauth/rules.json
     FORWARDAUTH_DOMAIN: example.com
   ```

It asks for the list of devices every 10 seconds, so a change to a device's
groups takes that long. While the server does not answer, the last list counts
for up to a day. A helper that starts meanwhile has none, and refuses everyone
until the server is back. Traefik's part is the same as for Tailscale.

## Settings

Environment variables. The helper does not start if one is wrong or unknown.

| Variable | Default | |
|----------|---------|-|
| `FORWARDAUTH_CAPABILITY` | none, required with Tailscale | the capability that holds the rules, such as `example.com/cap/services` |
| `FORWARDAUTH_DOMAIN` | none | the domain that completes short names in `hosts` |
| `FORWARDAUTH_CACHE_TTL` | `5s` | how long to remember what a device may open; `0s` asks for every request. Refusals of unknown addresses and errors are never remembered |
| `FORWARDAUTH_SOCKET` | `/var/run/tailscale/tailscaled.sock` | the Tailscale daemon's socket |
| `FORWARDAUTH_NETBIRD_URL` | none | the NetBird server. With it go the next two, and not the capability, the cache or the socket |
| `FORWARDAUTH_NETBIRD_TOKEN_FILE` | none | the file that holds the access token |
| `FORWARDAUTH_NETBIRD_RULES_FILE` | none | the file that says what each group may open |
| `FORWARDAUTH_LISTEN` | `:8080` | the address to serve on |
| `FORWARDAUTH_LOG_LEVEL` | `info` | `debug` also logs what it allows |

## When it refuses

Any doubt is a refusal. The log says who was refused, what they asked for and
why.

| Status | Meaning |
|--------|---------|
| `403` | no rule allows this device to open this host, or the address is not in the network |
| `400` | Traefik sent no single visitor address and host; check `trustForwardHeader` |
| `500` | a rule for this device has a mistake in it, such as `host` for `hosts`; none of its rules count until that is fixed |
| `503` | the Tailscale daemon does not answer, or there is no list from NetBird that is less than a day old |

If the helper itself is down, Traefik answers `500` for every service that
uses it.

`/healthz` answers `200` while the Tailscale daemon answers and is connected, or
the list from NetBird is less than a day old.
The image's health check uses it.

## Access to it

The helper needs no root and no capabilities, and the two calls it makes to
the Tailscale daemon only read. It believes the address Traefik sends, so
someone who can reach it directly can ask whether an address may open a host.
That opens nothing, but it is best on a network that only Traefik joins.

## Image

`ghcr.io/patrickh298/tailscale-forwardauth`, for `linux/amd64` and
`linux/arm64`. It holds one static program and the public certificate
authorities.

| Tag | Tracks |
|-----|--------|
| `1.2.3` | that version |
| `1.2` | the newest `1.2.x` |
| `latest` | the newest version |

[CI](.github/workflows/ci.yml) builds and publishes it on every merge to
`main`, so also for each merged dependency update, and every Monday. A build
with nothing new in it has the same digest as the one before.

## Updates

[Renovate](renovate.json) proposes every dependency update as a pull request
for review; nothing merges itself. The program uses only Go's standard
library, so what can change the image is the Go release. The rest is CI's
tools, and the Headscale, Tailscale, NetBird and Traefik releases that the image is
tested with: that pull request's **Image** check says whether the helper works
with them, before you update them anywhere it runs.

## Versions

Versions follow [semver](https://semver.org), and are set in one place,
[`version.go`](version.go).

- A change to the program needs the next version: MAJOR if existing settings
  or rules stop working, MINOR for something new, PATCH for a fix. The
  **Image** check fails without it. The merge publishes the image, a `vX.Y.Z`
  tag and a GitHub release.
- A dependency update needs none. It publishes the same version again, with a
  new digest, which is what Renovate proposes wherever the digest is pinned.

## Development

```sh
go test -race ./...
```

```sh
docker build -t tailscale-forwardauth:dev . && ci/e2e/test.sh tailscale-forwardauth:dev
```

The second runs the image in a small real tailnet, with Headscale, Traefik and
four devices, and takes under a minute. It needs Docker and `/dev/net/tun`. The
same for NetBird, with one device:

```sh
ci/e2e/netbird/test.sh tailscale-forwardauth:dev
```
