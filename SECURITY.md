# Security policy

This repository holds tailscale-forwardauth, which decides for Traefik whether
a device in a tailnet may open a service, and its container image. A weakness
in it can let a device open services its rules do not allow.

## Reporting a vulnerability

Please report privately, through GitHub: the repository's **Security** tab,
then **Report a vulnerability**. Do not open a public issue or pull request for
a security problem.

Useful details: the request, the rules and the configuration concerned, and
what a device can open that it should not.

## Scope

- In scope: the program, the image (`Dockerfile`), the examples and CI in this
  repository.
- Out of scope: vulnerabilities in Tailscale, Headscale, Traefik or Go
  themselves; report those to their projects. New Go releases arrive here
  through Renovate.
