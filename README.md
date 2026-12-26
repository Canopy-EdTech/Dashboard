# Dashboard

The dashboard for all Canopy products.

It is one Go program that serves plain web pages in the GOV.UK style. It never
talks to the products themselves: everything goes through the Postgres database
they share, one per school.

## What it does

- **Filter**: overview, browsing history search, rules with times, groups,
  networks, people, and settings.
- **Access**: who can use the dashboard, what each of them can do, and an audit
  log of every change and every browsing history search.

## Setup

1. Set up the database of each product you use. For Canopy Filter, that is
   `db/schema.sql` in its repository, or its migrations when upgrading.
2. In your OpenID Connect provider, register a client with the redirect address
   `<public_url>/auth/callback`.
3. Copy `config.example.json` to `config.json` and fill it in.
4. Run `go run .`, or `go build` and run `./Dashboard -config config.json`.

The dashboard creates and upgrades its own tables, in a Postgres schema called
`dashboard`, when it starts. Its database user must be allowed to create that
schema and to read and change the products' tables.

| Setting | Meaning |
| --- | --- |
| `listen_addr` | Address to listen on |
| `public_url` | How browsers reach the dashboard. Must be `https`, except on localhost |
| `tls_cert_path`, `tls_key_path` | Serve HTTPS directly. Leave empty behind a reverse proxy, which must pass on the original `Host` |
| `database_url` | The shared Postgres database |
| `timezone` | Zone that times are shown in |
| `owners` | Email addresses that always have full access. Everyone else is added under Access |
| `modules` | Products to show |
| `oidc` | Your identity provider. `username_claim` must hold an email address |

People are signed out after an hour without activity, or after 10 hours.
Removing someone or changing their permissions applies at once.

## Adding a product

Each product is a package in `modules/` that implements `dash.Module`
(`internal/dash/module.go`): its name, permissions, navigation, templates and
pages. List it in `products` in `main.go`, and schools can switch it on with
`modules` in their config.

The shared code then takes care of sign-in, navigation, permissions, error
pages and layout. A few rules:

- Every route names the permission it needs. The program refuses to start if
  the permission doesn't exist.
- Make changes through `Ctx.Change`, which writes the audit log in the same
  transaction. Use `Ctx.Audit` before showing sensitive data.
- Products own their tables. The dashboard never creates or alters them, and
  `Check` should give a clear error if they are missing.

## Tests

`go test ./...` skips the database tests unless `TEST_DATABASE_URL` points to a
Postgres server where databases can be created. Use a throwaway one:

```
docker run --rm -d -p 127.0.0.1:54329:5432 -e POSTGRES_PASSWORD=test postgres:17
env TEST_DATABASE_URL='postgres://postgres:test@127.0.0.1:54329/postgres?sslmode=disable' go test ./...
```

`modules/filter/testdata/schema.sql` is a copy of the Filter repository's
`db/schema.sql`. Update it when that changes.

## Licence

AGPL-3.0. Includes [GOV.UK Frontend](https://github.com/alphagov/govuk-frontend)
6.5.0 (MIT), without its GDS Transport font, which is only licensed for GOV.UK
services. Canopy is not connected to GOV.UK.
