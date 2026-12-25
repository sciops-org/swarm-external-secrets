# Bitwarden Secrets Manager

Set `SECRETS_PROVIDER=bitwarden` to read a secret by UUID. The Docker secret
name can be different from the Bitwarden key. The provider returns the whole
value, including JSON, spaces and newlines. It supports Secrets Manager only.

Each Swarm manager needs a local [External Secrets Bitwarden SDK server](https://github.com/external-secrets/bitwarden-sdk-server).
The plugin uses verified HTTPS to send the machine account token and UUID to
the helper. The helper authenticates to Bitwarden, decrypts the value and
returns it to the plugin. The plugin binary stays independent of the native SDK.

## Prepare each manager

1. Create a [machine account](https://bitwarden.com/help/machine-accounts/)
   with **Can read** on only the projects needed by the workloads. Anyone who
   can deploy stacks with this driver can request any UUID the account can
   read. Restrict deployment access accordingly.
2. Provision an [access token](https://bitwarden.com/help/access-tokens/) as
   a single line in `/run/ses-bitwarden/token` with mode `0600`. Use a private
   directory readable by the plugin. Recreate the files at boot. Keep the
   token out of labels, plugin environment values, command arguments and the
   shared log directory.
3. Issue a TLS certificate with IP subject alternative name `127.0.0.1`.
   Place the CA certificate at `/run/ses-bitwarden/ca.pem`. Store the server
   chain and private key separately at `/etc/ses-bitwarden/tls/cert.pem`
   and `/etc/ses-bitwarden/tls/key.pem`. Allow the helper user (UID 65532
   in v0.8.1) to read them. Keep the signing key off the manager.

## Start the SDK server

The helper has access to credentials and plaintext. It accepts upstream URLs
in request headers and also exposes write endpoints. Run one standalone
container per manager on a dedicated network. Restrict access to trusted
local processes and limit outbound access to the Bitwarden endpoints. Avoid
Swarm ingress, shared networks, HTTP proxies and Docker socket mounts.

The example uses the [v0.8.1 API](https://github.com/external-secrets/bitwarden-sdk-server/tree/v0.8.1)
and [Docker loopback publishing](https://docs.docker.com/engine/network/port-publishing/)
on Docker Engine 28 or later. Set `SDK_IMAGE` to a reviewed image pinned by
digest. Check the build's Go patch level and scan the image before deployment.
Review the [SDK terms](https://github.com/bitwarden/sdk-go/blob/v2.1.0/LICENSE.txt)
for your use. The SDK server is installed separately.

```sh
docker network create ses-bitwarden
docker run -d --name ses-bitwarden-sdk --restart unless-stopped \
  --network ses-bitwarden --publish 127.0.0.1:9998:9998 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount type=bind,src=/etc/ses-bitwarden/tls,dst=/certs,readonly \
  "${SDK_IMAGE:?Set SDK_IMAGE to the reviewed SDK server image}" --state-path=

curl --fail --cacert /run/ses-bitwarden/ca.pem https://127.0.0.1:9998/ready
```

Readiness verifies the listener and TLS. The first secret request checks
Bitwarden credentials and permissions. The empty state path disables session
persistence for plugin requests. Each read may require a new login.

## Configure the plugin

Use a disabled plugin built with Bitwarden support. The example narrows the
existing read-only host mount to the credential directory. The mount's
historical name is `spire-agent-socket`. No SPIRE agent is needed.

```sh
docker plugin set swarm-external-secrets:latest \
  SECRETS_PROVIDER=bitwarden \
  spire-agent-socket.source=/run/ses-bitwarden \
  BITWARDEN_ACCESS_TOKEN_FILE=/run/host/token \
  BITWARDEN_SDK_CA_FILE=/run/host/ca.pem \
  BITWARDEN_SDK_SERVER_URL=https://127.0.0.1:9998 \
  ENABLE_ROTATION=false
docker plugin enable swarm-external-secrets:latest
```

Both file paths are required **inside the plugin**. The SDK URL defaults to
the value above. It accepts an HTTPS origin with a literal loopback IP and
an optional port. The provider trusts only the configured CA bundle and
refuses redirects.

For a different [Bitwarden region or self-hosted deployment](https://bitwarden.com/help/secrets-manager-kubernetes-operator/),
set both upstream URLs on the disabled plugin before enabling it.

| Deployment | `BITWARDEN_API_URL` | `BITWARDEN_IDENTITY_URL` |
| --- | --- | --- |
| US cloud | Leave unset | Leave unset |
| EU cloud | `https://api.bitwarden.eu` | `https://identity.bitwarden.eu` |
| Self-hosted example | `https://bw.example.org/api` | `https://bw.example.org/identity` |

The helper must independently trust the upstream TLS certificate. For a
private CA, configure trust in the helper as well.

## Deploy a stack

Replace the example UUID with the ID of a secret the machine account can
read. Save the following as `stack.yml` and run
`docker stack deploy -c stack.yml demo`.

```yaml
version: "3.8"
services:
  app:
    image: busybox:1.37
    command: ["sleep", "3600"]
    secrets:
      - db_password
secrets:
  db_password:
    driver: swarm-external-secrets:latest
    labels:
      bitwarden_secret_id: "a977304e-7bce-412f-8e91-a50b308c1390"
      secret_reuse: "false"
```

The task receives `/run/secrets/db_password`. The label must be a nonzero
hyphenated UUID. Name lookup, field selection, writes and automatic rotation
are unsupported. With `secret_reuse: "false"`, new tasks request a fresh
value. To pick up a change, roll the service with
`docker service update --force demo_app`. Running tasks retain their files
until replaced.

## Operations and testing

- Replace the token atomically in its directory. The plugin reopens it for
  each request. Restart the helper after renewing its certificate, and
  restart the plugin after changing its CA bundle.
- Check the helper and CA first for connection errors. On HTTP 400 check the
  token, region, project permissions and UUID. The SDK server can return the
  same status for login and lookup failures. The plugin suppresses response
  bodies and never falls back to a previous value on a failed read.
- Swarm accepts 1 to 511,999 bytes per secret. The provider limits the full
  SDK response to 4 MiB and allows four concurrent requests per instance.
  Queueing counts toward the 30-second timeout.
- Run `go test -race ./... -run Bitwarden` for provider and driver tests.
  On a disposable Linux single-manager Swarm, run
  `bash scripts/tests/smoke-test-bitwarden.sh` from the repository root.
  CI uses a local HTTPS mock with synthetic credentials. It compares mounted
  bytes silently, replaces the token and verifies that a denied read fails
  the next task. Test real credentials separately with a disposable project.
