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
package io.gravitee.policy.jwt;

import static io.gravitee.policy.jwt.alg.Signature.HMAC_HS256;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.BadJWSException;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import io.gravitee.policy.jwt.configuration.JWTPolicyConfiguration;
import io.gravitee.policy.jwt.jwk.selector.NoKidJWSVerificationKeySelector;
import io.gravitee.policy.jwt.utils.JWKBuilder;
import io.gravitee.policy.jwt.utils.TokenTypeVerifierFactory;
import java.time.Instant;
import java.util.Date;
import org.junit.jupiter.api.Test;

/**
 * Pins the Nimbus contract this policy matches on: "Expired JWT" is raised only after the signature verifies.
 */
class NimbusExpiredJwtContractTest {

    private static final String SECRET = "0123456789abcdef0123456789abcde!";
    private static final String OTHER_SECRET = "fedcba9876543210fedcba987654321!";

    @Test
    void expired_jwt_is_raised_only_after_the_signature_verifies() throws Exception {
        DefaultJWTProcessor<SecurityContext> processor = processor(SECRET);

        BadJWTException expired = assertThrows(BadJWTException.class, () -> processor.process(signed(SECRET, -120), null));
        assertThat(expired).hasMessage("Expired JWT");

        assertThrows(BadJWSException.class, () -> processor.process(signed(OTHER_SECRET, -120), null));
    }

    private static DefaultJWTProcessor<SecurityContext> processor(String secret) throws Exception {
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(
            new NoKidJWSVerificationKeySelector<>(
                HMAC_HS256.getAlg(),
                new ImmutableJWKSet<>(new JWKSet(JWKBuilder.buildKey(null, secret, HMAC_HS256.getAlg())))
            )
        );
        processor.setJWSTypeVerifier(TokenTypeVerifierFactory.build(new JWTPolicyConfiguration.TokenTypValidation()));
        return processor;
    }

    private static SignedJWT signed(String secret, long secondsFromNow) throws Exception {
        SignedJWT jwt = new SignedJWT(
            new JWSHeader(HMAC_HS256.getAlg()),
            new JWTClaimsSet.Builder().expirationTime(Date.from(Instant.now().plusSeconds(secondsFromNow))).build()
        );
        jwt.sign(new MACSigner(secret));
        return jwt;
    }
}
