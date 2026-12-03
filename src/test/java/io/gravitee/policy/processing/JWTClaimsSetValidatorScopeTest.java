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
package io.gravitee.policy.processing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.nimbusds.jwt.proc.JWTProcessor;
import io.gravitee.common.security.jwt.LazyJWT;
import io.gravitee.gateway.reactive.api.context.ContextAttributes;
import io.gravitee.gateway.reactive.api.context.base.BaseExecutionContext;
import java.util.Date;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class JWTClaimsSetValidatorScopeTest {

    private static final ClaimsCacheScope SCOPE_A = ClaimsCacheScope.ofKeySource("key-source-a");
    private static final ClaimsCacheScope SCOPE_B = ClaimsCacheScope.ofKeySource("key-source-b");

    private RSAKey keyA;
    private RSAKey keyB;
    private String signedToken;
    private JWTClaimsSetValidator validator;

    @BeforeEach
    void setUp() throws Exception {
        keyA = new RSAKeyGenerator(2048).keyID("kid").generate();
        keyB = new RSAKeyGenerator(2048).keyID("kid").generate();
        SignedJWT jwt = new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("kid").build(),
            new JWTClaimsSet.Builder().subject("user").expirationTime(new Date(System.currentTimeMillis() + 3_600_000)).build()
        );
        jwt.sign(new RSASSASigner(keyA));
        signedToken = jwt.serialize();

        BaseExecutionContext ctx = mock(BaseExecutionContext.class);
        when(ctx.getAttribute(ContextAttributes.ATTR_API)).thenReturn("API");
        validator = JWTClaimsSetValidator.create(ctx);
    }

    private static JWTProcessor<SecurityContext> processorFor(RSAKey key) {
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(
            new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, new ImmutableJWKSet<>(new JWKSet(key.toPublicJWK())))
        );
        return processor;
    }

    @Test
    void should_apply_the_cache_per_scope() throws Exception {
        assertThat(validator.extract(SCOPE_A, processorFor(keyA), new LazyJWT(signedToken)).getSubject()).isEqualTo("user");

        assertThatThrownBy(() -> validator.extract(SCOPE_B, processorFor(keyB), new LazyJWT(signedToken))).isInstanceOf(
            BadJOSEException.class
        );
    }

    @Test
    void should_apply_the_cache_per_scope_for_a_string_token() throws Exception {
        validator.extract(SCOPE_A, processorFor(keyA), signedToken);

        assertThatThrownBy(() -> validator.extract(SCOPE_B, processorFor(keyB), signedToken)).isInstanceOf(BadJOSEException.class);
    }

    @Test
    void should_process_a_token_once_when_the_scope_is_the_same() throws Exception {
        JWTProcessor<SecurityContext> processor = mock(JWTProcessor.class);
        when(processor.process(any(JWT.class), any())).thenReturn(
            new JWTClaimsSet.Builder().subject("s").expirationTime(new Date(System.currentTimeMillis() + 60_000)).build()
        );

        validator.extract(SCOPE_A, processor, new LazyJWT(signedToken));
        validator.extract(SCOPE_A, processor, new LazyJWT(signedToken));

        verify(processor, times(1)).process(any(JWT.class), any());
        assertThat(validator.validClaimsSetCache.size()).isEqualTo(1);
    }

    @Test
    void should_cache_a_token_once_per_scope() throws Exception {
        validator.extract(SCOPE_A, processorFor(keyA), new LazyJWT(signedToken));
        validator.extract(SCOPE_B, processorFor(keyA), new LazyJWT(signedToken));

        assertThat(validator.validClaimsSetCache.size()).isEqualTo(2);
    }

    @Test
    void should_not_cache_a_token_when_there_is_no_scope() throws Exception {
        JWTProcessor<SecurityContext> processor = mock(JWTProcessor.class);
        when(processor.process(any(String.class), any())).thenReturn(new JWTClaimsSet.Builder().subject("s").build());

        validator.extract(ClaimsCacheScope.NONE, processor, signedToken);
        validator.extract(ClaimsCacheScope.NONE, processor, signedToken);

        verify(processor, times(2)).process(any(String.class), any());
        assertThat(validator.validClaimsSetCache.isEmpty()).isTrue();
    }

    @Test
    void should_invalidate_a_token_in_the_given_scope_only() throws Exception {
        validator.extract(SCOPE_A, processorFor(keyA), new LazyJWT(signedToken));
        validator.extract(SCOPE_B, processorFor(keyA), new LazyJWT(signedToken));

        JWTClaimsSet invalidated = validator.invalidate(SCOPE_A, new LazyJWT(signedToken));

        assertThat(invalidated.getSubject()).isEqualTo("user");
        assertThat(validator.validClaimsSetCache.size()).isEqualTo(1);
    }

    @Test
    void should_invalidate_nothing_when_there_is_no_scope() throws Exception {
        validator.extract(SCOPE_A, processorFor(keyA), signedToken);

        assertThat(validator.invalidate(ClaimsCacheScope.NONE, signedToken)).isNull();
        assertThat(validator.validClaimsSetCache.size()).isEqualTo(1);
    }

    @Test
    void should_not_show_the_token_or_the_scope_in_a_cache_key() throws Exception {
        validator.extract(SCOPE_A, processorFor(keyA), new LazyJWT(signedToken));

        String shown = validator.validClaimsSetCache.keys().toString();

        assertThat(shown).doesNotContain(signedToken).doesNotContain("key-source-a");
    }
}
