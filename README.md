# netbird-forwardauth

ForwardAuth provider for [NetBird](https://netbird.io): lets
[Traefik](https://traefik.io) open each service only to the devices that your
NetBird rules name it for.

1. Someone opens `https://tv.example.com` on a device in your NetBird network.
2. Before Traefik passes the request on, it asks this helper.
3. The helper knows from the NetBird server whose address the request came from,
   and which of NetBird's rules are for that device.
4. If the description of one of those rules names `tv.example.com`, the request
   goes through. Otherwise the visitor gets a short refusal.

NetBird's own rules decide which devices reach which ports. They cannot tell
apart the services behind one port, which is what this is for.

Nobody signs in a second time and there are no cookies or redirects, so apps
on phones and televisions work as well as browsers.

It decides who may open a service, not what they may do in it. Keep each
service's own sign-in.

## Rules

There is no list to keep beside the helper. Who may open what is part of
NetBird's own access rules (**Access Control → Policies**): write the services
in a policy's **description**, on a line that starts with `services:`.

| Policy | Sources | Destinations | Port | Description |
|--------|---------|--------------|------|-------------|
| Family | `family` | `servers` | TCP 443 | `services: tv, read` |
| Admins | `admins` | `servers` | all | `services: *` |

The devices in the policy's sources may then open those services:

| Entry | Allows |
|-------|--------|
| `tv` | `tv.` followed by `FORWARDAUTH_DOMAIN` |
| `wiki.example.org` | exactly that name |
| `*` | every host |

Commas or spaces separate the entries. Other lines of the description are free
text. A device that several policies cover may open the services of all of them.

A policy opens no service:

- without such a line;
- while it, or its rule, is off or set to drop;
- with a mistake in its line, such as a name with a slash. The log says so;
- with posture checks, because NetBird does not tell the helper which devices
  pass them. The log says so.

Only the sources count, also in a policy that works in both directions. The
helper does not look at a policy's destinations or ports: which devices reach
which ports stays NetBird's own work.

Whoever can edit policies in NetBird decides who opens which service. Users with
the role *User* can neither edit nor read them; the token of any service user
can read them.

It asks the server for the devices and policies every 10 seconds, so a change to
them takes that long. While the server does not answer, the last answers count
for up to a day. A helper that starts meanwhile has none, and refuses everyone
until the server is back. Traefik asks only when a request starts: a stream or
WebSocket that is already open goes on.

## Setup

**1. NetBird:**

- policies that let the groups reach port 443 of the host that runs Traefik,
  with the services in their descriptions, as above;
- under **Team → Service Users**, a user with the role *Auditor*, which can only
  read, and an access token for it. Tokens last a year at most: write the new
  one to the same file in time, which needs no restart.

**2. This helper** runs beside Traefik:
[`compose.example.yaml`](compose.example.yaml).

**3. Traefik** asks it through a middleware, here in a file for the file
provider:

```yaml
http:
  middlewares:
    netbird:
      forwardAuth:
        address: http://netbird-forwardauth:8080/auth
        trustForwardHeader: false
```

Set `trustForwardHeader` to `false` rather than leaving it out: it makes
Traefik drop any address or host name the visitor claims.

Traefik must see each visitor's own NetBird address. If something in between
replaces it, such as Docker's userland proxy, the visitor is refused.

**4. Each service's router** names the middleware:

```yaml
traefik.http.routers.tv.middlewares: netbird@file
```

A router without it is not checked, so consider setting it for a whole entry
point (`--entrypoints.websecure.http.middlewares=netbird@file`).

## Settings

Environment variables. The helper does not start if one is wrong or unknown.

| Variable | Default | |
|----------|---------|-|
| `FORWARDAUTH_NETBIRD_URL` | none, required | the NetBird server, such as `https://netbird.example.com` |
| `FORWARDAUTH_NETBIRD_TOKEN_FILE` | none, required | the file that holds the access token |
| `FORWARDAUTH_DOMAIN` | none | the domain that completes short names in the policies |
| `FORWARDAUTH_LISTEN` | `:8080` | the address to serve on |
| `FORWARDAUTH_LOG_LEVEL` | `info` | `debug` also logs what it allows |

## When it refuses

Any doubt is a refusal. The log says who was refused, what they asked for and
why.

| Status | Meaning |
|--------|---------|
| `403` | no policy lets this device open this host, or the address is not in the network |
| `400` | Traefik sent no single visitor address and host; check `trustForwardHeader` |
| `503` | the last answers from NetBird are more than a day old, or there are none |

If the helper itself is down, Traefik answers `500` for every service that
uses it.

`/healthz` answers `200` while there are answers from NetBird less than a day old. The
image's health check uses it.

## Access to it

The helper needs no root, no capabilities and nothing of the host. It believes
the address Traefik sends, so someone who can reach it directly can ask whether
an address may open a host. That opens nothing, but it is best on a network that
only Traefik joins.

## Image

`ghcr.io/patrickh298/netbird-forwardauth`, for `linux/amd64` and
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
tools, and the NetBird and Traefik releases that the image is tested with: that
pull request's **Image** check says whether the helper works with them, before
you update them anywhere it runs.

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
docker build -t netbird-forwardauth:dev . && ci/e2e/test.sh netbird-forwardauth:dev
```

The second runs the image in a small real network, with a NetBird server,
Traefik and four devices, and takes about a minute. It needs Docker and
`/dev/net/tun`.
