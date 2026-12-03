/*
 * Copyright © 2015 The Gravitee team (http://gravitee.io)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.gravitee.policy.v3.jwt.jwks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.gravitee.el.TemplateEngine;
import io.gravitee.policy.processing.ClaimsCacheScope;
import io.gravitee.policy.v3.jwt.jwks.hmac.MACJWKSourceResolver;
import io.gravitee.policy.v3.jwt.jwks.retriever.ResourceRetriever;
import io.gravitee.policy.v3.jwt.jwks.rsa.RSAJWKSourceResolver;
import io.gravitee.policy.v3.jwt.resolver.SignatureKeyResolver;
import java.util.Base64;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;

class JWKSourceResolverCacheScopeTest {

    private static final String SECRET_A = "a-shared-secret-of-at-least-32-bytes-A";
    private static final String SECRET_B = "a-shared-secret-of-at-least-32-bytes-B";

    private static SignatureKeyResolver resolving(String key) throws Exception {
        SignatureKeyResolver resolver = mock(SignatureKeyResolver.class);
        when(resolver.resolve()).thenReturn(key);
        return resolver;
    }

    private static String publicKeyPem() throws Exception {
        byte[] encoded = new RSAKeyGenerator(2048).generate().toRSAPublicKey().getEncoded();
        return (
            "-----BEGIN PUBLIC KEY-----\n" +
            Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(encoded) +
            "\n-----END PUBLIC KEY-----"
        );
    }

    private static URLJWKSourceResolver<SecurityContext> urlResolver(String url) throws Exception {
        TemplateEngine templateEngine = mock(TemplateEngine.class);
        when(templateEngine.getValue("expression", String.class)).thenReturn(url);
        return new URLJWKSourceResolver<>(templateEngine, "expression", mock(ResourceRetriever.class));
    }

    @Test
    void should_scope_a_shared_secret_by_its_value() throws Exception {
        ClaimsCacheScope scopeA = new MACJWKSourceResolver<>(resolving(SECRET_A)).claimsCacheScope();

        assertThat(scopeA)
            .isNotEqualTo(ClaimsCacheScope.NONE)
            .isEqualTo(new MACJWKSourceResolver<>(resolving(SECRET_A)).claimsCacheScope())
            .isNotEqualTo(new MACJWKSourceResolver<>(resolving(SECRET_B)).claimsCacheScope());
    }

    @Test
    void should_scope_a_public_key_by_its_value() throws Exception {
        String pemA = publicKeyPem();
        ClaimsCacheScope scopeA = new RSAJWKSourceResolver<>(resolving(pemA)).claimsCacheScope();

        assertThat(scopeA)
            .isNotEqualTo(ClaimsCacheScope.NONE)
            .isEqualTo(new RSAJWKSourceResolver<>(resolving(pemA)).claimsCacheScope())
            .isNotEqualTo(new RSAJWKSourceResolver<>(resolving(publicKeyPem())).claimsCacheScope());
    }

    @Test
    void should_scope_a_jwks_url_by_its_value_once_resolved() throws Exception {
        ClaimsCacheScope scopeA = urlResolver("https://a.example.com/jwks.json").claimsCacheScope();

        assertThat(scopeA)
            .isNotEqualTo(ClaimsCacheScope.NONE)
            .isEqualTo(urlResolver("https://a.example.com/jwks.json").claimsCacheScope())
            .isNotEqualTo(urlResolver("https://b.example.com/jwks.json").claimsCacheScope());
    }

    @Test
    void should_not_cache_by_default() {
        JWKSourceResolver<SecurityContext> resolver = () -> CompletableFuture.<JWKSource<SecurityContext>>completedFuture(null);

        assertThat(resolver.claimsCacheScope()).isEqualTo(ClaimsCacheScope.NONE);
    }
}
