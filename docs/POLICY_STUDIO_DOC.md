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


