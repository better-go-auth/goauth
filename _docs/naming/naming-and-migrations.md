# Table and column naming, host models and migrations

goauth owns a handful of GORM models (`user`, `session`, `account`, `verification`, and the tables of the
organization, jwt, two-factor and passkey plugins). This page explains how their table and column names are
chosen, how to relate your own models to them, and how to let your own tooling (AutoMigrate, Atlas) own the DDL.

goauth **never replaces** your `gorm.Config.NamingStrategy`. `SetupGoAuth` wraps it: goauth's tables and columns
are named by goauth's rules, everything else (your models, join tables, index and constraint names) is named by
your namer exactly as before.

## Presets

| `GoAuth.Naming` | tables | columns | use it when |
| --- | --- | --- | --- |
| `NamingBetterAuth` (default) | `user`, `session`, `account`, `verification`, `organization`, `member`, `invitation`, `team`, `teamMember`, `organizationRole`, `jwks`, `twoFactor`, `passkey` | `snake_case` (`email_verified`) | the database is shared with TypeScript better-auth, or already exists |
| `NamingGORM` | the host namer's names: `users`, `sessions`, `team_members`, ... | the host namer's names | goauth is the only writer and you want normal GORM conventions |

The default preset produces exactly the schema goauth always produced, so existing databases keep working
without any change.

```go
cfg := config.AuthConfig{ /* ... */ }
cfg.GoAuth.UseGORMNaming() // or: cfg.GoAuth.Naming = config.NamingGORM
```

Under `NamingGORM` your namer's settings apply (`SingularTable`, `TablePrefix`, `NameReplacer`, `NoLowerCase`):

```go
db, _ := gorm.Open(dialector, &gorm.Config{
    NamingStrategy: schema.NamingStrategy{SingularTable: true, TablePrefix: "app_"},
})
// goauth tables: app_user, app_session, app_team_member, ...
```

## Overrides

All of these apply on top of either preset:

```go
cfg.GoAuth.TablePrefix = "auth_"                              // prefix on every goauth table
cfg.GoAuth.TableNames  = map[string]string{"user": "app_users"} // per model (better-auth model name or Go struct name)
cfg.GoAuth.ColumnCase  = config.ColumnCamel                    // BetterAuth preset only: userId, emailVerified, ...
cfg.GoAuth.Columns     = map[string]map[string]string{        // like better-auth's `fields` option
    "user":    {"emailVerified": "email_ok"},
    "session": {"token": "session_token"},
}
```

* Model keys are better-auth's model names: `user`, `session`, `account`, `verification`, `organization`,
  `member`, `invitation`, `team`, `teamMember`, `organizationRole`, `jwks`, `twoFactor`, `passkey`
  (constants `models.ModelUser`, ...).
* Field keys are the json name of the field (`emailVerified`); the Go field name (`EmailVerified`) works too.
  An unknown field is an error at start-up.
* goauth's queries resolve every column through the schema, so renamed columns work in every repository.
* `TablePrefix` is applied by goauth to its own tables only (the host's `TablePrefix` is not added twice).

## Relating your models to goauth's

`github.com/better-go-auth/goauth/models` exposes goauth's models as type aliases:

```go
import goauthmodels "github.com/better-go-auth/goauth/models"

type Course struct {
    ID      string
    OwnerID string            `gorm:"size:255;not null"`
    Owner   goauthmodels.User `gorm:"foreignKey:OwnerID"`
}

auth, err := goauth.SetupGoAuth(ctx, api, opts) // first: configures the names on db
// ...
db.AutoMigrate(&Course{})                       // then: the FK points at goauth's user table
db.Preload("Owner").Find(&courses)
db.Joins("Owner").Find(&courses)
```

Notes:

* **Order matters.** `SetupGoAuth` (or `goauth.Namer`) must run before your code parses goauth's models on that
  `*gorm.DB`: GORM caches each model's schema (including the table name) per database the first time it sees it.
  Parsing a goauth model before that caches the default names.
* **Foreign key types.** goauth IDs are strings (32 characters by default, `Advanced.Database` can change the
  format). Declare your FK column with the same type and size as goauth's id column (`size:255` is safe on every
  database; on MySQL a differently sized or collated column makes the FK creation fail).
* **Migration order.** goauth's tables must exist before your FK tables: run `SetupGoAuth` in Auto mode first,
  or migrate `goauth.Models(...)` together with your models in one `AutoMigrate`/Atlas run (GORM and Atlas order
  by dependency).
* **Same struct name.** A host struct that is also called `User` is fine: goauth's models name their own table
  (`TableName(namer)`), so under the default preset your `User` goes to `users` and goauth's to `user`. If your
  namer produces the same table (e.g. `SingularTable` gives both `user`, or the GORM preset gives both `users`),
  list your models in `GoAuthOptions.HostModels`: `SetupGoAuth` then fails with a clear collision error, and you
  resolve it with `TableNames`/`TablePrefix`.
* **Reads only.** Read goauth's rows through GORM as much as you like, but write them through goauth's API
  (sign-up, update-user, admin, ...): that is what runs hooks, the session cache and session revocation. A raw
  `db.Save(&user)` bypasses them.

Two databases in one process may use different configurations (the table name follows the namer of the database
that parses the model). Calling `SetupGoAuth` twice on one `*gorm.DB` is fine with the same naming configuration
and an error with a different one.

## Models and who owns the DDL

```go
goauth.Models(plugins ...plugin.Plugin) []any   // core + each plugin's models, once each, parents first; static
(*GoAuth).Models() []any                        // the same for an installed instance
goauth.Namer(host schema.Namer, opts GoAuthOptions) (schema.Namer, error)
```

`Models` needs no database and no `Init`; plugins that own tables implement `plugin.ModelProvider`
(org, jwt, two-factor, passkey; admin and the other plugins only extend core tables).

`GoAuth.Migration` chooses what `SetupGoAuth` does:

| mode | behavior |
| --- | --- |
| `MigrateAuto` (default) | runs the core migrator (or `GoAuthOptions.Migrator`) and every plugin migrator |
| `MigrateVerify` | runs nothing; fails listing every missing table or column of `Models()` |
| `MigrateOff` | runs nothing, checks nothing |

### Host AutoMigrate

```go
opts := goauth.GoAuthOptions{ /* Conn: db, Plugins: ..., GoAuth config ... */ }
ns, err := goauth.Namer(db.Config.NamingStrategy, opts)
db.Config.NamingStrategy = ns
db.AutoMigrate(goauth.Models(opts.Plugins...)...)
```

then run goauth with `Migration: config.MigrateVerify` (or `MigrateOff`).

`AutoMigrate(goauth.Models(...))` creates exactly the schema of Auto mode. There is no foreign key from
`session.active_organization_id` to `organization`: deleting an organization clears the active organization
(and role, type and active team) on its sessions in code, in the database and in secondary storage.

### Atlas

Do not add `atlas-provider-gorm` to your goauth-using module's dependencies unless you use Atlas; the loader is a
separate small program:

```go
// cmd/atlas-loader/main.go
package main

import (
    "fmt"
    "io"
    "os"

    "ariga.io/atlas-provider-gorm/gormschema"
    "github.com/better-go-auth/goauth"
    "github.com/better-go-auth/goauth/src/config"
    "github.com/better-go-auth/goauth/src/plugins/org"
    "gorm.io/gorm"
)

func main() {
    cfg := goauth.GoAuthOptions{}
    cfg.GoAuth.UseGORMNaming() // the same naming configuration the application uses
    plugins := []plugin.Plugin{ /* the same plugins, constructed without a database: org.New(...), jwt.New(...) */ }

    ns, err := goauth.Namer(nil, cfg)
    if err != nil { panic(err) }
    stmts, err := gormschema.New("postgres", gormschema.WithConfig(&gorm.Config{NamingStrategy: ns})).
        Load(append(goauth.Models(plugins...), &Course{} /* your models */)...)
    if err != nil { panic(err) }
    io.WriteString(os.Stdout, stmts)
}
```

`goauth.Namer` also records the configuration as the default for goauth models parsed with a plain namer, so a
loader that builds its own `gorm.Config` still sees the right names. In `atlas.hcl`:

```hcl
data "external_schema" "gorm" {
  program = ["go", "run", "./cmd/atlas-loader"]
}
```

## Indexes and migration behavior change

The unique indexes `idx_member_org_user` (member organization + user) and `idx_passkey_credential_id_unique`
(passkey credential id) used to be created by raw SQL; they are now struct tags so AutoMigrate and Atlas see them.
The index names are unchanged, so databases that already have them are untouched.

Behavior change: previously a database holding duplicate rows booted with the index skipped and an error logged.
AutoMigrate would now fail on such a database, so in Auto mode the migration checks first and returns:

```
gorm/migrate-org: table "member" holds 2 duplicated (organization, user) memberships, so the unique index
"idx_member_org_user" cannot be created; delete the extra member rows and migrate again
```

(the passkey migrator reports `table "passkey" ... duplicated credential IDs ... "idx_passkey_credential_id_unique"`).
Delete the extra rows and start again.

## Start-up checks

`SetupGoAuth` returns an error for: two goauth models on one table, a `GoAuthOptions.HostModels` entry on a goauth
table, an unknown field in `Columns`, two fields on one column, an unknown `Migration` mode, and a `*gorm.DB` that
was already configured with a different naming configuration. `goauth.MustSetupGoAuth` panics instead of returning
the error.
