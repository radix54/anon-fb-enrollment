[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# anon-fb-enrollment

Key custody: enrolls Participants on an explicit request (refused while a round is open, D5), creates their LSAG keypair, wraps x_i under k_S and returns it to its owner after each login.

Part of the anonymous feedback system (anon-fb). See the architecture and
crypto protocol spec for the design; decision numbers (D1-D27) refer to it.

## Rules

- Only this service mounts `k_s`, and only its role can read `enrollment`.
- No grant on the `submissions` schema. On `rounds`, only the `open_round` view.

## API

The routes are described in anon-fb-protocol's `api/openapi.yaml`. Both need a
token with the `participant` realm role.

| Route | Answer |
| --- | --- |
| `POST /api/enroll/v1/me` | 201 `{pk}`; 409 `round_open` while a round is open; 409 `already_enrolled` |
| `GET /api/enroll/v1/me/key` | 200 `{pk, sk}`, never cached; 404 `not_found` before enrollment |
| `GET /healthz` | 204, no token |

x_i is wrapped with AES-256-GCM under k_S, with `SecretKeyAAD(sub, pk)` as
associated data, so a wrapped key copied to another row fails to unwrap.

## Layout

| Path | Contents |
| --- | --- |
| `cmd/anon-fb-enrollment` | Reads the configuration and k_S, migrates the `enrollment` schema, serves the API |
| `internal/api` | The handlers, over a small `Store` interface |
| `internal/store` | The PostgreSQL queries behind `Store` |
| `internal/config` | The environment variables below |
| `migrations` | The embedded `NNNN_name.up.sql` files, applied on start |

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ADDR` | `:8080` | Listen address |
| `DB_HOST` | `postgres` | Database host (port 5432) |
| `DB_NAME` | `apocm` | Database name |
| `DB_USER` | required | The `enroll_svc` role |
| `DB_PASSWORD_FILE` | required | Docker secret file with that role's password |
| `OIDC_ISSUER` | `https://auth.localhost/realms/apocm` | Token issuer |
| `OIDC_AUDIENCE` | `apocm-api` | Token audience |
| `OIDC_JWKS_URL` | `http://keycloak:8080/realms/apocm/protocol/openid-connect/certs` | Signing keys (EdDSA only) |
| `K_S_FILE` | `/run/secrets/k_s` | k_S, 32 raw bytes |

## Development

```sh
make init       # once per clone: install Go tools, enable the commit-msg hook
make vet test   # vet and run the tests
make lint       # golangci-lint
make shellcheck # ShellCheck (native if installed, else Docker)
make fuzz       # run every fuzz target for FUZZTIME (default 30s)
```

## Authors
### Group: Deep Thought
- 267234 Marco Egidio Pusceddu (@MARCO5P)
- 267646 Lorenzo Radice (@ozneroL541)

## License
Copyright (C) 2026 Marco Egidio Pusceddu, Lorenzo Radice

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see http://www.gnu.org/licenses/.
