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
package io.gravitee.policy.v3.jwt.jwks.hmac;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.proc.SecurityContext;
import io.gravitee.policy.jwt.jwk.AbstractJWKTest;
import io.gravitee.policy.v3.jwt.resolver.SignatureKeyResolver;
import java.security.KeyPair;
import java.text.ParseException;
import org.junit.jupiter.api.Test;

class MACJWKSourceResolverTest extends AbstractJWKTest {

    @Test
    void shouldRejectMissingKey() {
        assertThrows(ParseException.class, () -> new MACJWKSourceResolver<>((SignatureKeyResolver) () -> null));
    }

    @Test
    void shouldResolveSharedSecret() throws Exception {
        assertNotNull(new MACJWKSourceResolver<SecurityContext>(() -> "shared-secret-value").resolve().get());
    }

    @Test
    void shouldRejectSshRsaMaterial() throws Exception {
        KeyPair keyPair = generateKeyPair(2048, JWSAlgorithm.RS256);
        String publicKey = toSSHPublicKeyFormat(keyPair.getPublic());
        SignatureKeyResolver resolver = () -> publicKey;

        assertThrows(ParseException.class, () -> new MACJWKSourceResolver<>(resolver));
    }

    @Test
    void shouldRejectPemMaterial() throws Exception {
        KeyPair keyPair = generateKeyPair(2048, JWSAlgorithm.RS256);
        String publicKey = toPEMFormat(keyPair.getPublic());
        SignatureKeyResolver resolver = () -> publicKey;

        assertThrows(ParseException.class, () -> new MACJWKSourceResolver<>(resolver));
    }
}
