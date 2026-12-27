# Dashboard

The dashboard for all Canopy products.

It serves plain web pages in the GOV.UK style. It never talks to the products
themselves: everything goes through the Postgres database they share, one per
school.

This repository also holds `canopy-signin`, the login service for the dashboard
and every other Canopy product. It is a separate program, so that pupils'
devices can reach the login page without being able to reach the dashboard.

## What it does

- **Filter**: overview, browsing history search, rules with times, unblock
  requests from the block page, a check of what happens to a website and why, groups, networks, people, and settings.
- **Access**: who can use the dashboard, what each of them can do, and an audit
  log of every change and every browsing history search.

## Setup

1. Start each product you use once, so that it sets up its tables. All programs
   use the same database.
2. Set up the login service, as described below.
3. Copy `config.example.json` to `config.json` and fill it in.
4. Run `go run .`, or `go build` and run `./Dashboard -config config.json`.

The dashboard and `canopy-signin` create and upgrade their own tables, in
Postgres schemas called `dashboard` and `signin`, when they start. Their
database user must be allowed to create schemas and to read and change the
products' tables.

| Setting | Meaning |
| --- | --- |
| `listen_addr` | Address to listen on |
| `public_url` | How browsers reach the dashboard. Must be `https`, except on localhost |
| `tls_cert_path`, `tls_key_path` | Serve HTTPS directly. Leave empty behind a reverse proxy, which must pass on the original `Host` |
| `database_url` | The shared Postgres database |
| `timezone` | Zone that times are shown in. Use the same as in the filter's config, or **Check a website** gets the times of rules wrong |
| `owners` | Email addresses that always have full access. Everyone else is added under Access |
| `modules` | Products to show |

People are signed out after an hour without activity, or after 10 hours.
Removing someone or changing their permissions applies at once.

## Login service

1. In your OpenID Connect provider, register one web application with the
   redirect address `<public_url>/callback`, where `public_url` is that of the
   login service. No other Canopy product needs its own.
2. Copy `signin.example.json` to `signin.json` and fill it in.
3. Run `go run ./cmd/canopy-signin`, or `go build ./cmd/canopy-signin` and run
   `./canopy-signin -config signin.json`.

| Setting | Meaning |
| --- | --- |
| `public_url` | How browsers reach the login service, pupils' included. Must be `https`, except on localhost |
| `issuer`, `client_id`, `client_secret` | Your identity provider |
| `username_claim` | What identifies people. The dashboard needs it to hold an email address |
| `groups_claim` | Where the provider lists the groups someone is in. Usually `groups`, the default |
| `allowed_domains` | Email domains that may sign in |

`listen_addr`, `tls_cert_path`, `tls_key_path`, `database_url` and `log_level`
work as they do for the dashboard.

- **Google**: the issuer is `https://accounts.google.com`.
- **Microsoft**: the issuer is
  `https://login.microsoftonline.com/<tenant id>/v2.0`, and `username_claim` is
  usually `preferred_username`.
- **Nextcloud** (the "OIDC Identity Provider" app): the issuer is the address of
  your Nextcloud, and users need a verified email address.

Canopy Filter can put people in its groups by their groups at the provider. Link
them in the dashboard under Filter, Login groups.

- **Google** doesn't provide groups.
- **Microsoft** only does after you add a groups claim to the ID token in the app
  registration. It sends object IDs instead of names, and leaves groups out for
  people in more than 200, so choose "Groups assigned to the application".
- **Nextcloud** sends its internal group IDs, which can differ from the names it
  shows.

Signing in to one product does not sign anyone in to another: each keeps its own
session and decides who has access.

A product uses the service by adding its name and return address to
`signin.services`, sending browsers to the `login_url` in `signin.settings` with
`service` and `state`, and looking up the `code` they return with in
`signin.codes`, which also lists the person's `groups`. `internal/signin/client.go` does this for programs in this
repository. A product must check that `state` belongs to the same browser, and
only accept codes with its own service name.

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

`modules/filter/testdata/filter.sql` is a copy of the Filter repository's
`db/migrations/001_baseline.sql`, and the numbered files next to it are copies
of its later migrations. The Filter repository's `db/testdata/signin.sql` is a copy of
`internal/database/migrations/002_signin.sql` here.

## Licence

AGPL-3.0. Includes [GOV.UK Frontend](https://github.com/alphagov/govuk-frontend)
6.5.0 (MIT), without its GDS Transport font, which is only licensed for GOV.UK
services. Canopy is not connected to GOV.UK.
