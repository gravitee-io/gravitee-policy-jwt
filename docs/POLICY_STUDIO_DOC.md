## Overview
You can use the `jwt` policy to validate the token signature and expiration date before sending the API call to the target backend.

Some authorization servers use OAuth2 protocol to provide access tokens. These access token can be in JWS/JWT format. For the RFC standards, see:

- JWS (JSON Web Signature) standard RFC: https://tools.ietf.org/html/rfc7515

- JWT (JSON Web Token) standard RFC: (https://tools.ietf.org/html/rfc7519

A JWT is composed of three parts: a header, a payload and a signature.
You can see some examples here: http://jwt.io.

- The header contains attributes indicating the algorithm used to sign the token.

- The payload contains some information inserted by the AS (Authorization Server), such as the expiration date and UID of the user.

Both the header and payload are encoded with Base64, so anyone can read the content.

- The third and last part is the signature (for more details, see the RFC).



## Usage
The policy will inspect the JWT:

- Header to extract the key id (`kid` attribute) of the public key. If no key id is found then it uses the `x5t` field.
    - If `kid` is present and no key corresponding is found, the token is rejected.
    - If `kid` is missing and no key corresponding to `x5t` is found, the token is rejected.
- Claims (payload) to extract the issuer (`iss` attribute)

Using these two values, the gateway can retrieve the corresponding public key.

Regarding the client_id, the standard behavior is to read it from the `azp` claim, then if not found in the `aud` claim and finally in the `client_id` claim.
You can override this behavior by providing a custom `clientIdClaim` in the configuration.

### Attributes

| Name | Description |
|------|-------------|
| jwt.token | JWT token extracted from the `Authorization` HTTP header |
| jwt.claims | A map of claims registered in the JWT token body, used for extracting data from it. Only if `extractClaims` is enabled in the policy configuration. |

#### Example

Given the following JWT claims (payload):

```json
{
  "iss": "Gravitee.io AM",
  "sub": "1234567890",
  "name": "John Doe",
  "admin": true
}
```

You can extract the issuer from JWT using the following Expression Language statement:

<pre> {#context.attributes['jwt.claims']['iss']} </pre>

### Nested claim extraction

Both `clientIdClaim` and `userClaim` support dot-notation paths to extract values from nested JWT structures.

Given the following JWT payload:

```json
{
  "iss": "my-issuer",
  "sub": "svc-account",
  "act": {
    "repository": "my-org/my-repo"
  },
  "realm_access": {
    "preferred_username": "alice"
  }
}
```

Configure the policy as follows to resolve nested values:

| Field | Value |
|-------|-------|
| `clientIdClaim` | `act.repository` → resolves to `my-org/my-repo` |
| `userClaim` | `realm_access.preferred_username` → resolves to `alice` |

**Flat-claim precedence:** If a JWT contains a top-level claim whose name literally includes a dot (e.g., `"act.repository": "flat-value"`), that flat claim takes precedence over any nested path traversal. This ensures full backward compatibility with existing tokens and configurations.


### Issuer and audience

On an MCP Proxy API, when `protectedResourceMetadata.authorizationServers` is set, no subscription is required and the `iss` claim must be exactly one of the listed values, including any trailing slash. A token with another `iss` is left to the API's other plans, so this plan can sit next to plans for other issuers or plans that require a subscription; if no plan takes the token, the gateway answers 401 with a `WWW-Authenticate` challenge. If your authorization server issues tokens under another issuer than the one clients use for discovery (for example Microsoft Entra ID v1 and v2 tokens), list both. Every listed value is advertised to clients, so put the one to use for discovery first. On a plan that requires a subscription, the subscription ties the token to an application: the listed values are only advertised, and `iss` is not checked against them.

When `audiences` is set, the `aud` claim must contain at least one of the listed values. On an MCP Proxy API with authorization servers, nothing else ties the token to this API, so `audiences` is required there: with none set, every request is rejected with `JWT_INVALID_AUDIENCE`.

Such a plan is selected for any JWT. When the API has several of them, give each one a selection rule, such as `{#context.attributes['jwt'].claims['iss'] == 'https://issuer.example.com'}`.

### Expressions in authorization servers and audiences

Each entry of `protectedResourceMetadata.authorizationServers` and of `audiences` can hold a Gravitee Expression Language (EL) expression, resolved on every request. A multi-tenant MCP Proxy can then serve each host from its own realm of the authorization server:

```json
{
    "protectedResourceMetadata": {
        "authorizationServers": ["https://idp.example.com/realms/{#request.host.split('[.:]')[0]}"]
    },
    "audiences": ["https://{#request.host.split(':')[0]}/mcp"]
}
```

A request to `tenant-a.mcp.example.com` then trusts tokens issued by `https://idp.example.com/realms/tenant-a` for the audience `https://tenant-a.mcp.example.com/mcp`, and its metadata document advertises that realm.

Each realm signs with its own keys, so build the JWKS URL (`resolverParameter`, which also supports EL) from the same realm label, for example `https://idp.example.com/realms/{#request.host.split('[.:]')[0]}/protocol/openid-connect/certs`.

- An entry without `{#` is used as it is: no expression is evaluated, and the plan behaves as without expression support.
- An expression must not contain spaces: the plan form refuses whitespace inside a value. Use method calls such as `.matches('…')` and `.split('…')`, and write operators without surrounding spaces.
- `#request.host` includes the port when the client sends one, for example `tenant-a.mcp.example.com:8443`. Use `{#request.host.split(':')[0]}` for the host name alone, or `{#request.host.split('[.:]')[0]}` for its first label.
- Host names are case-insensitive and clients may send them in any case. An expression is case-sensitive, so a host in another case resolves to another value, which no token matches. Add `.toLowerCase()`, as in `{#request.host.toLowerCase().split('[.:]')[0]}`, to accept any case.
- An expression that fails to evaluate, or resolves to nothing or to a blank value, is ignored. A resolved authorization server must also be an absolute `http` or `https` URL with a host, neither query nor fragment, and no `.` or `..` path segment, or it is ignored. Duplicates are dropped.
- Plan selection, the `iss` check, the metadata document and the `resource_metadata` hint all use the authorization servers resolved for the request. When none resolves, the plan takes no token (they are left to the API's other plans, and the gateway answers 401 if none takes them), no metadata document is served, and the `WWW-Authenticate` challenge carries no `resource_metadata`. When the configured audiences resolve to nothing, every token is rejected with `JWT_INVALID_AUDIENCE`: an empty resolution never means "any audience".
- Whether the plan requires a subscription depends on the configured entries only, never on what they resolve to.

**Recommended pattern.** Keep the base URL of the authorization server fixed and take only the realm label from the request, ideally checked against the host names you serve:

```
{#request.host.matches('[a-z0-9-]+[.]mcp[.]example[.]com(:[0-9]+)?')?'https://idp.example.com/realms/'+#request.host.split('[.:]')[0]:null}
```

A host that does not match resolves to nothing, so this plan takes none of its tokens. Never take the host of the authorization server from the request, as in `https://{#request.host}/…`: the client chooses `Host`, and would then choose the issuer the plan trusts.

**Tenant isolation.** Derive the realm from the same value the backend uses to route tenants: `Host`, `X-Forwarded-Host` or the path. If the plan picks the realm from one value and the backend routes on another, a token issued for one tenant can reach another tenant.

**Proxies that rewrite `Host`.** When a load balancer or an ingress in front of the gateway rewrites `Host`, `#request.host` is no longer what the client sent, and every tenant resolves to the same value. Make the proxy keep the original `Host`, or read the header it forwards it in, such as `{#request.headers['X-Forwarded-Host'][0]}`, only if that proxy always sets the header and clients cannot set it themselves.

**Caching.** The metadata document and the challenge depend on `Host`. A cache or CDN in front of the gateway must include `Host` in its cache key, or it serves one tenant's document to another.




## Errors
These templates are defined at the API level, in the "Entrypoint" section for v4 APIs, or in "Response Templates" for v2 APIs.
The error keys sent by this policy are as follows:

| Key |
| ---  |
| JWT_MISSING_TOKEN |
| JWT_INVALID_TOKEN |
| JWT_INVALID_CERTIFICATE_BOUND_THUMBPRINT |
| JWT_REVOKED |
| JWT_INSUFFICIENT_SCOPE |
| JWT_UNTRUSTED_ISSUER |
| JWT_INVALID_AUDIENCE |


