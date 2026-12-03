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
package io.gravitee.policy.v3.jwt;

import static io.gravitee.gateway.api.ExecutionContext.ATTR_API;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.gravitee.el.TemplateEngine;
import io.gravitee.gateway.api.ExecutionContext;
import io.gravitee.gateway.api.Request;
import io.gravitee.gateway.api.Response;
import io.gravitee.gateway.api.http.HttpHeaders;
import io.gravitee.node.api.cache.Cache;
import io.gravitee.policy.api.PolicyChain;
import io.gravitee.policy.api.PolicyResult;
import io.gravitee.policy.jwt.alg.Signature;
import io.gravitee.policy.jwt.configuration.JWTPolicyConfiguration;
import io.gravitee.policy.processing.JWTClaimsSetValidator;
import io.gravitee.policy.v3.jwt.resolver.KeyResolver;
import io.gravitee.reporter.api.http.Metrics;
import java.util.Date;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

@ExtendWith(MockitoExtension.class)
class JWTPolicyV3ClaimsCacheScopeTest {

    private static final String SECRET_A = "a-shared-secret-of-at-least-32-bytes-A";
    private static final String SECRET_B = "a-shared-secret-of-at-least-32-bytes-B";
    private static final String KEY_EXPRESSION = "prop['key']";

    @Mock
    private ExecutionContext executionContext;

    @Mock
    private Request request;

    @Mock
    private Response response;

    @Mock
    private PolicyChain policyChain;

    @Mock
    private JWTPolicyConfiguration configuration;

    @Mock
    private TemplateEngine templateEngine;

    private JWTPolicyV3 policy;
    private String token;

    @BeforeEach
    void init() throws Exception {
        lenient().when(request.metrics()).thenReturn(Metrics.on(System.currentTimeMillis()).build());
        lenient().when(executionContext.getAttribute(ATTR_API)).thenReturn("API_ID");
        lenient().when(executionContext.getTemplateEngine()).thenReturn(templateEngine);
        token = tokenSignedWith(SECRET_A);
        lenient().when(configuration.getSignature()).thenReturn(Signature.HMAC_HS256);
        lenient().when(configuration.getPublicKeyResolver()).thenReturn(KeyResolver.GIVEN_KEY);
        lenient().when(configuration.getResolverParameter()).thenReturn(KEY_EXPRESSION);
        policy = new JWTPolicyV3(configuration);
    }

    private static String tokenSignedWith(String secret) throws Exception {
        SignedJWT jwt = new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.HS256).build(),
            new JWTClaimsSet.Builder().subject("user").expirationTime(new Date(System.currentTimeMillis() + 3_600_000)).build()
        );
        jwt.sign(new MACSigner(secret.getBytes()));
        return jwt.serialize();
    }

    /** The policy takes the token out of the request it accepts, so each request carries its own header. */
    private void sendRequest() {
        lenient().when(request.headers()).thenReturn(HttpHeaders.create().set("Authorization", "Bearer " + token));
        policy.onRequest(request, response, executionContext, policyChain);
    }

    // The v3 policy builds a new processor for every request, so the cache size is the only way to observe a cache hit.
    private int cachedEntries() {
        JWTClaimsSetValidator validator = (JWTClaimsSetValidator) ReflectionTestUtils.getField(policy, "jwtClaimsSetValidator");
        return ((Cache<?, ?>) ReflectionTestUtils.getField(validator, "validClaimsSetCache")).size();
    }

    @Test
    void should_apply_the_cache_per_resolved_key() {
        when(templateEngine.getValue(KEY_EXPRESSION, String.class)).thenReturn(SECRET_A, SECRET_B);

        sendRequest();
        verify(policyChain, timeout(2_000)).doNext(request, response);

        sendRequest();
        verify(policyChain, timeout(2_000)).failWith(argThat(result -> JWTPolicyV3.JWT_INVALID_TOKEN_KEY.equals(result.key())));
        verify(policyChain, times(1)).doNext(request, response);
    }

    @Test
    void should_serve_a_token_from_the_cache_for_the_same_resolved_key() {
        when(templateEngine.getValue(KEY_EXPRESSION, String.class)).thenReturn(SECRET_A);

        sendRequest();
        verify(policyChain, timeout(2_000).times(1)).doNext(request, response);
        sendRequest();

        verify(policyChain, timeout(2_000).times(2)).doNext(request, response);
        assertThat(cachedEntries()).isEqualTo(1);
    }

    @Test
    void should_remove_a_token_refused_for_its_certificate_thumbprint_from_the_cache() {
        when(templateEngine.getValue(KEY_EXPRESSION, String.class)).thenReturn(SECRET_A);
        JWTPolicyConfiguration.ConfirmationMethodValidation confirmationMethod = new JWTPolicyConfiguration.ConfirmationMethodValidation();
        confirmationMethod.getCertificateBoundThumbprint().setEnabled(true);
        when(configuration.getConfirmationMethodValidation()).thenReturn(confirmationMethod);
        when(executionContext.request()).thenReturn(request);

        sendRequest();

        verify(policyChain, timeout(2_000)).failWith(any(PolicyResult.class));
        assertThat(cachedEntries()).isZero();
    }
}
