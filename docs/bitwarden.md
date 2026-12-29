# Bitwarden Secrets Manager

The experimental Bitwarden provider uses the [official Go SDK](https://github.com/bitwarden/sdk-go/tree/v2.1.0)
inside the plugin. It authenticates directly to Bitwarden Secrets Manager
and reads one secret by UUID. The Docker secret name may differ from the
Bitwarden key. The provider preserves the whole value, including JSON,
spaces and newlines.

## Build the plugin

The default release is CGO-free and omits Bitwarden. The SDK uses a native
library through [CGO](https://github.com/bitwarden/sdk-go/blob/v2.1.0/INSTRUCTIONS.md).
Review the [SDK license](https://github.com/bitwarden/sdk-go/blob/v2.1.0/LICENSE.txt#L40-L68)
for your use and any redistribution of an SDK-enabled build.

On each Linux Swarm manager, run this from a clean checkout with Docker
BuildKit. The script builds the image and creates a disabled local plugin.

```sh
BITWARDEN=true bash scripts/build-plugin.sh ses-build:bitwarden swarm-external-secrets:bitwarden
```

For a standalone image, use `docker build --build-arg BITWARDEN=true -t ses-build:bitwarden .`.
For a Go build, use `CGO_ENABLED=1 go build -tags bitwarden .` with a C toolchain.

## Prepare each manager

1. Create a [machine account](https://bitwarden.com/help/machine-accounts/)
   with **Can read** on only the projects needed by the workloads. Anyone who
   can deploy stacks with this driver can request any UUID the account can
   read. Restrict deployment access accordingly.
2. Create the plugin log directory and a separate private token directory.

    ```sh
    sudo mkdir -p /run/swarm-external-secrets
    sudo install -d -m 0700 /run/ses-bitwarden
    ```

3. Provision a [machine account access token](https://bitwarden.com/help/access-tokens/)
   as a single line in `/run/ses-bitwarden/token` with mode `0600`. Recreate
   the directories and token at boot. Keep the token out of labels, plugin
   environment values, command arguments and the shared log directory.

## Configure the plugin

The example narrows the existing read-only host mount to the credential
directory. Its historical name is `spire-agent-socket`. No SPIRE agent is
needed. The token path is the path **inside the plugin**.

```sh
docker plugin set swarm-external-secrets:bitwarden \
  SECRETS_PROVIDER=bitwarden \
  spire-agent-socket.source=/run/ses-bitwarden \
  BITWARDEN_ACCESS_TOKEN_FILE=/run/host/token \
  ENABLE_ROTATION=false \
  ENABLE_MONITORING=false
```

For a different [region or self-hosted deployment](https://bitwarden.com/help/secrets-manager-kubernetes-operator/),
set both HTTPS URLs with `docker plugin set` before enabling the plugin.
Use only trusted endpoints. The identity service receives the login request.

| Deployment | `BITWARDEN_API_URL` | `BITWARDEN_IDENTITY_URL` |
| --- | --- | --- |
| US cloud (default) | `https://api.bitwarden.com` | `https://identity.bitwarden.com` |
| EU cloud | `https://api.bitwarden.eu` | `https://identity.bitwarden.eu` |
| Self-hosted example | `https://bw.example.org/api` | `https://bw.example.org/identity` |

The SDK verifies the server certificates. For a private CA, add its public
root certificate to the plugin's CA bundle when building the plugin.
Enable the plugin once the credentials and endpoints are in place.

```sh
docker plugin enable swarm-external-secrets:bitwarden
```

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
    driver: swarm-external-secrets:bitwarden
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

- Replace the token atomically in its directory. Each lookup opens the file,
  creates an SDK client and logs in without persisting session state. The
  first lookup checks credentials and permissions.
- On authentication failure, check the token, region and TLS trust. On read
  failure, check the UUID and project permissions. The plugin suppresses SDK
  error details and returns no stale value on failure.
- Swarm accepts 1 to 511,999 bytes per secret. The provider allows four
  concurrent lookups. Queueing counts toward the 30-second timeout. A
  native call already in progress can finish after the caller times out
  and holds its slot until it returns.
- Run `go test -race -tags bitwarden -run Bitwarden ./...` for provider and
  driver tests. On a disposable Linux single-manager Swarm with Go and
  OpenSSL, run `bash scripts/tests/smoke-test-bitwarden.sh` from the repository
  root. The smoke test runs the SDK against local HTTPS identity and API
  endpoints with synthetic credentials and encrypted fixtures. It checks
  mounted bytes, token replacement and task rejection after a denied read.
