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
package io.gravitee.policy.v3.jwt.processor;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.nimbusds.jwt.proc.JWTProcessor;
import io.gravitee.policy.jwt.alg.Signature;
import io.gravitee.policy.processing.JWTClaimsSetValidator;
import io.gravitee.policy.v3.jwt.exceptions.InvalidTokenException;
import io.gravitee.policy.v3.jwt.jwks.JWKSourceResolver;
import java.util.concurrent.CompletableFuture;

/**
 * @author David BRASSELY (david.brassely at graviteesource.com)
 * @author GraviteeSource Team
 */
public abstract class AbstractKeyProcessor<C extends SecurityContext> implements KeyProcessor {

    private JWKSourceResolver<C> jwkSourceResolver;

    private static final DefaultJWTClaimsVerifier claimsVerifier = new DefaultJWTClaimsVerifier<>();

    // To ensure compatibility with previous version of JWT policy.
    // TODO: should be configurable from policy configuration.
    static {
        claimsVerifier.setMaxClockSkew(0);
    }

    protected final JWTClaimsSetValidator validator;

    public AbstractKeyProcessor(JWTClaimsSetValidator validator) {
        this.validator = validator;
    }

    @Override
    public CompletableFuture<JWTClaimsSet> process(Signature signature, String token) {
        return jwkSourceResolver
            .resolve()
            .thenCompose(jwkSource -> {
                if (jwkSource == null) {
                    return CompletableFuture.failedFuture(new IllegalStateException("could not resolve jwk source"));
                }
                ConfigurableJWTProcessor<C> jwtProcessor = new DefaultJWTProcessor<>();
                jwtProcessor.setJWTClaimsSetVerifier(claimsVerifier);
                jwtProcessor.setJWSKeySelector(jwsKeySelector(jwkSource, signature));

                try {
                    return CompletableFuture.completedFuture(computeClaimsSet(jwtProcessor, token));
                } catch (Exception ex) {
                    throw new InvalidTokenException(ex);
                }
            });
    }

    public void setJwkSourceResolver(JWKSourceResolver<C> jwkSourceResolver) {
        this.jwkSourceResolver = jwkSourceResolver;
    }

    public JWTClaimsSet invalidate(String token) {
        return validator.invalidate(jwkSourceResolver.claimsCacheScope(), token);
    }

    private JWTClaimsSet computeClaimsSet(JWTProcessor jwtProcessor, String token) throws BadJOSEException, JOSEException {
        return validator.extract(jwkSourceResolver.claimsCacheScope(), jwtProcessor, token);
    }

    abstract JWSKeySelector<C> jwsKeySelector(JWKSource<C> jwkSource, Signature signature);
}
