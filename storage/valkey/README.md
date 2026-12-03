# Valkey storage

`Config.Username` selects a named ACL user. An empty username preserves authentication
as `default`, including password-only configurations. `Config.Password` supplies the
password. With `oauthconfig`, set `OAUTH_VALKEY_USERNAME`, `OAUTH_VALKEY_PASSWORD`
(or `OAUTH_VALKEY_PASSWORD_FILE`) and `OAUTH_VALKEY_KEY_PREFIX`. Custom environment
prefixes apply to all these variables.

## ACL permissions

Provision each service with a separate user and key prefix. For
`Config{Username: "service", Password: password, KeyPrefix: "service:"}`, an
administrator can provision the following rule (replace the password placeholder
through your secret provisioning mechanism):

```text
ACL SETUSER service reset on >PASSWORD ~service:* +@read +@write +@connection -@dangerous +eval +evalsha +script|load +scan
```

The trailing colon is part of `KeyPrefix`; the matching key rule is `~service:*`.
The rule permits data operations, connection setup, Lua execution and script loading,
and the scans used by storage. It excludes dangerous commands such as database
flushes and ACL administration. Lua scripts also require permission for their data
commands and keys. These permissions support Valkey 8 and Redis 6.0.

Key ACLs deny reads, writes and deletes outside the prefix, but `SCAN` can reveal
other services' key names. Do not treat this configuration as key-name isolation.
Automatic family revocation index migration additionally requires `+info`; see
[migration instructions](../../docs/client-management.md#valkey-revocation-index-migration).

See the [Valkey ACL reference](https://valkey.io/docs/topics/acl/) for command and
key permission rules.
