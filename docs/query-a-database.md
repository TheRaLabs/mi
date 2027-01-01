# Let your agent query a database, without the password and without changing it

Your agent writes the SQL. mi signs in to Postgres, runs that one statement in a read-only
transaction, and gives the rows back. The agent never sees the connection URL, and nothing it writes
changes the database.

**What was run, and what wasn't.** Every step here was run on 30 December 2026 against Postgres 17 and 14, with and
without TLS, and through PgBouncer in transaction mode. The tests that attack it were run on Postgres 19 too, and the SQL for a role in Supabase's own Postgres image, by its
`postgres` user. The notes on Supabase, Neon and RDS come from their docs, read the same day, and were **not** run on
those services. If something differs, [tell us](https://github.com/TheRaLabs/mi/issues).

You need [mi](https://github.com/TheRaLabs/mi#quickstart) connected to your agent. No local model is used, so you can skip
`mi init`.

## 1. Make a role that can only read

Give mi a role of its own, not the one your app uses. This prints the SQL for it:

```bash
mi databases role shop --hide users.email --hide users.phone > mi-role.sql
```

- **`shop`** is what your agent will call the database. The role is `mi_shop`, or what you give with `--role`.
- **`--hide`** names a column the role may not read. Postgres itself refuses it then, whatever the
  SQL says: an alias, `SELECT *` and a function of Postgres's own all fail. The error speaks of the whole
  table, so mi tells the agent that it can name the other columns.
- **`--schema NAME`** reads another schema than `public`. Give it once for each.

mi runs none of this. Read the file, then run it as the owner of the tables or as an admin:

```bash
psql "$YOUR_ADMIN_URL" -f mi-role.sql
```

The role has no password yet, so nobody can sign in with it. In `psql`, this asks you for one and
sends the server only a hash of it. Use a long random one:

```
\password mi_shop
```

- **A view that reads a table with a hidden column is left out,** since it could show the column. The SQL
  says which. If one is harmless: `GRANT SELECT ON the_view TO mi_shop`.
- **A function of yours can still return a hidden column,** if it runs as its owner (`SECURITY DEFINER`): it reads
  what its owner may, and everybody may call it unless you say otherwise. Only you know what it returns. The SQL
  warns with their names, and so does `mi databases check`. To close one: `REVOKE EXECUTE ON FUNCTION
  get_user FROM PUBLIC`, then grant it to the roles that need it.
- **A new table stays closed** until you run the SQL again.

## 2. Add the database

```bash
mi databases add shop --store --description "the shop: users, orders, products"
```

It asks for the connection URL, hidden as you type, and keeps it in your keychain:

```
postgres://mi_shop:PASSWORD@HOST:5432/DATABASE
```

A sign in the password that isn't a letter or a digit has to be percent-encoded, such as `%40` for `@`.
mi checks the URL before it keeps it. To keep it somewhere else, give `--ref` with any
[reference a secret can have](configuration.md#configuration), and leave out `--store`. On a server with no
keychain, that is [a private file](server-without-a-screen.md#2-add-a-key).

Then see what the role may do:

```bash
mi databases check shop
```

It signs in, changes nothing, and lists what would make mi refuse the role, the tables it may write,
and the columns it may read whose names look personal or secret. A good role gives two lines, and a third
where the server has logical replication on (see [What it doesn't do](#what-it-doesnt-do)):

```
signed in to shop: role mi_shop, database shop, Postgres 17.0
may read     12 table(s) and view(s)
```

**If mi can't verify the server's certificate,** `check` gives the command that shows it to you, such as
`mi certs add postgres://db.example.com:5432`. Compare the fingerprint with the server's own
before you say yes. mi then takes that certificate from that server and no other.

## 3. Ask

> How many orders did we get last week, by country?

The agent calls `query_db`. To see what it sees, run a query yourself:

```bash
mi databases query shop 'SELECT country, count(*) FROM orders WHERE at > $1 GROUP BY 1' 2026-12-23
```

Afterwards, the exact SQL is in your record, with which agent wrote it and how many rows it got:

```bash
mi history --uses shop
```

## What holds, and why

| An agent can't | Because |
|---|---|
| change data | Its statement runs inside `BEGIN READ ONLY`. mi has already read something there, and after that Postgres refuses to make the transaction writable. `default_transaction_read_only`, which a session can turn off, isn't what this relies on |
| write through a `SECURITY DEFINER` function | The transaction is read-only for whoever the function runs as |
| leave the transaction | The server takes one statement per call, and refuses a text with two. mi sends no second one, then rolls back and hangs up |
| get around it with `EXPLAIN ANALYZE CREATE TABLE … AS` | Postgres does run that one in a read-only transaction. The rollback takes it back |
| run a program or write a file on the server | `COPY` is refused before it is sent. mi also refuses a role that could do it another way: a superuser, or one with file, program, replication or `dblink` rights |
| read more than you allow | `max_rows` is asked for in the protocol, not in the SQL. One answer is at most 64,000 characters |
| run longer than you allow | Postgres stops the query at `timeout_seconds`. If it doesn't, mi tells it to and hangs up. A lower limit of the role's own is kept |
| see the password | It is taken out of every answer and error. An error at sign-in names no host and no user |

`allow_powerful_role = true` accepts a role mi would refuse. The rest still holds, but such a role may be able to reach
files, programs or other servers from a `SELECT`.

## What it doesn't do

- **Hide a column by its name.** Values under a name such as `password` or `api_token` are taken out, but
  `SELECT password AS p` gets past that. Use `--hide`, so that Postgres keeps the column.
- **Keep what it reads from the agent's provider.** The rows go to your agent, and so to the
  company whose model it runs on. Hide what must not go there.
- **Stop these, which Postgres lets a read-only transaction do:**
  - `pg_terminate_backend` ends other connections **of the same role**. That is why mi needs a role of its own.
  - `pg_logical_emit_message` writes a message for whatever reads the server's logical replication. It matters only
    if something of yours acts on such messages. `check` says when the role can.
  - A function of yours that reaches outside by itself, such as one that calls `dblink` as its owner. mi looks for the usual
    ones, and can't know one that hides it. `REVOKE EXECUTE` takes it away.
  - A slow query still costs the server work until it is stopped.
- **Protect a weak password.** An agent can have the database repeat guesses, and see which one mi takes
  out. `check` says when a password is easy to guess.
- **Record values.** The SQL is recorded whole, but of the values for `$1` and on only their length. A long one can
  be more SQL, for a function such as `query_to_xml` that runs a text.
- **Write, or speak to MySQL.** For a write, put a script under
  [`[commands]`](what-an-agent-can-do.md#when-the-agent-knows-the-command).
- **Work for [an agent in a container](agent-in-a-container.md).** A client's token has no databases.

## Settings

```toml
[databases.shop]
ref = "keychain://mi/shop"      # where the URL is kept
description = "the shop: users, orders, products"
confirm = false                 # true: a dialog shows each query before it runs
max_rows = 200                  # 1 to 10000
timeout_seconds = 10            # 1 to 600
allow_powerful_role = false
```

`[security] agent_query_db = false` turns the tool off for agents. `mi databases query` still works.

**What the URL may say.** One host, by TCP. `sslmode`: any host but this machine gets TLS with a verified or
pinned certificate, whatever `sslmode` is content with, and `sslmode=disable` works for `localhost` only.
`channel_binding` works as in `psql`. Any other setting that changes the connection, such as `options`, `sslrootcert` or a second
host, is refused and not ignored.

A host on your private network needs no `allow_private_hosts`. That list is for
places an agent may name, and here only you name one.

## Hosted databases

From each provider's docs, and not run there:

- **[Supabase](https://supabase.com/docs/guides/database/connecting-to-postgres).** Its servers have a certificate
  from Supabase's own authority, so you have to pin it (below). Their dashboard has the authority's certificate, under
  the database's SSL settings. Direct connections use IPv6. The shared pooler has IPv4: its user is
  `mi_shop.PROJECT-REF`, at port 5432 or 6543. mi refuses the first user, `postgres`, which may use replication and end
  others' queries. Run the SQL from step 1 as that user.
- **[Neon](https://neon.com/docs/connect/connect-securely).** Its certificates are from a public authority, so there is
  nothing to pin, and `channel_binding=require` in its URLs works. A role made in the Neon console belongs to
  `neon_superuser`, which may end others' queries and use replication, so mi refuses it. Run the SQL from step 1 instead.
- **[Amazon RDS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html).** Its certificates are from
  Amazon's own authority for RDS, whose certificates are on that page, so you have to pin the server's too. mi refuses
  the first user, `postgres`, since it is in `rds_superuser`. Run the SQL from step 1.

**To pin a certificate that a provider's authority signed,** let OpenSSL check it first. This prints the server's
fingerprint only if the authority in `AUTHORITY.pem` vouches for it:

```bash
openssl s_client -starttls postgres -verify_return_error -CAfile AUTHORITY.pem -connect HOST:5432 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

It has to be the one that `mi certs add postgres://HOST:5432` shows. (macOS's own `openssl` can't do this:
`brew install openssl` has one that can.) When the provider renews the server's certificate, mi says `cert_changed`,
sends nothing, and you do this again.
