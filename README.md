# authkit

A small Go helper that lets a service accept cloud-stack-issued bearer tokens.
`Client` calls cloud-stack's `POST /v1/auth:introspect` with the service's own
token, `Cache` remembers each answer briefly (keyed by the token's SHA-256,
never the raw token), and `Authenticator` ties the two together for a
service's auth middleware.

```go
auth := authkit.NewAuthenticator(cloudStackURL, serviceToken, 0) // 0 = 60s cache
id, err := auth.Authenticate(ctx, bearer)
if err == nil && id.Active { /* id.ActorID, id.Scopes, ... */ }
```

Standard library only. Moved out of cloud-stack (where it lived as
`github.com/geekychris/cloud-stack/authkit`) so other services can build
without a cloud-stack checkout.
