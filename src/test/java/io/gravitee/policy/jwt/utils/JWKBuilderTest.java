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
package io.gravitee.policy.jwt.utils;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import io.gravitee.policy.jwt.jwk.AbstractJWKTest;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class JWKBuilderTest extends AbstractJWKTest {

    @Test
    void shouldBuildHmacKeyFromSharedSecret() throws Exception {
        JWK jwk = JWKBuilder.buildHMACKey("kid", "shared-secret-value-32b-minimum!!", JWSAlgorithm.HS256);

        assertInstanceOf(OctetSequenceKey.class, jwk);
    }

    @Test
    void shouldBuildHmacKeyFromBase64SharedSecret() throws Exception {
        byte[] secret = "0123456789abcdef0123456789abcdef".getBytes();
        String encoded = Base64.getEncoder().encodeToString(secret);

        JWK jwk = JWKBuilder.buildHMACKey("kid", encoded, JWSAlgorithm.HS256);

        assertArrayEquals(secret, ((OctetSequenceKey) jwk).toByteArray());
    }

    @Test
    void shouldKeepLookAlikeSecrets() throws Exception {
        assertInstanceOf(OctetSequenceKey.class, JWKBuilder.buildHMACKey("kid", "ssh-rsa not-a-key", JWSAlgorithm.HS256));
        assertInstanceOf(OctetSequenceKey.class, JWKBuilder.buildHMACKey("kid", "ssh-rsa", JWSAlgorithm.HS256));
        assertInstanceOf(OctetSequenceKey.class, JWKBuilder.buildHMACKey("kid", "ssh-rsa AAAA", JWSAlgorithm.HS256));
        assertInstanceOf(OctetSequenceKey.class, JWKBuilder.buildHMACKey("kid", "ssh-rsa !!!", JWSAlgorithm.HS256));
        assertInstanceOf(OctetSequenceKey.class, JWKBuilder.buildHMACKey("kid", "{not-json", JWSAlgorithm.HS256));
        assertInstanceOf(OctetSequenceKey.class, JWKBuilder.buildHMACKey("kid", "-----BEGIN not a key-----", JWSAlgorithm.HS256));
    }

    @Test
    void shouldRejectSshRsaMaterialForHmac() throws Exception {
        KeyPair keyPair = generateKeyPair(2048, JWSAlgorithm.RS256);
        String standard = toSSHPublicKeyFormat(keyPair.getPublic());
        String blob = standard.substring(standard.indexOf(' ') + 1);

        assertThrows(KeyException.class, () -> JWKBuilder.buildHMACKey("kid", standard, JWSAlgorithm.HS256));
        assertThrows(KeyException.class, () -> JWKBuilder.buildHMACKey("kid", "ssh-rsa " + blob + "\tuser@host", JWSAlgorithm.HS256));
        assertThrows(KeyException.class, () -> JWKBuilder.buildHMACKey("kid", "ssh-rsa " + blob + "user@host", JWSAlgorithm.HS256));
    }

    @Test
    void shouldRejectOtherOpenSshPublicKeysForHmac() {
        assertThrows(KeyException.class, () ->
            JWKBuilder.buildHMACKey("kid", openSshLine("ssh-ed25519", new byte[32]), JWSAlgorithm.HS256)
        );
        assertThrows(KeyException.class, () ->
            JWKBuilder.buildHMACKey("kid", openSshLine("ecdsa-sha2-nistp256", new byte[32]), JWSAlgorithm.HS256)
        );
    }

    @Test
    void shouldRejectPemMaterialForHmac() throws Exception {
        KeyPair keyPair = generateKeyPair(2048, JWSAlgorithm.RS256);

        assertThrows(KeyException.class, () -> JWKBuilder.buildKey("kid", toPEMFormat(keyPair.getPublic()), JWSAlgorithm.HS256));
    }

    @Test
    void shouldRejectEcPemMaterialForHmac() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair keyPair = generator.generateKeyPair();

        assertThrows(KeyException.class, () -> JWKBuilder.buildHMACKey("kid", toPEMFormat(keyPair.getPublic()), JWSAlgorithm.HS256));
    }

    @Test
    void shouldRejectRsaJwkMaterialForHmac() throws Exception {
        KeyPair keyPair = generateKeyPair(2048, JWSAlgorithm.RS256);
        String jwk = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic()).keyID("kid").build().toJSONString();

        assertThrows(KeyException.class, () -> JWKBuilder.buildHMACKey("kid", jwk, JWSAlgorithm.HS256));
    }

    @Test
    void shouldRejectEcJwkMaterialForHmac() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        ECPublicKey publicKey = (ECPublicKey) generator.generateKeyPair().getPublic();
        String jwk = new ECKey.Builder(Curve.P_256, publicKey).build().toJSONString();

        assertThrows(KeyException.class, () -> JWKBuilder.buildHMACKey("kid", jwk, JWSAlgorithm.HS256));
    }

    @Test
    void shouldRejectOkpJwkMaterialForHmac() throws Exception {
        byte[] x = new byte[32];
        x[0] = 1;
        String jwk = new OctetKeyPair.Builder(Curve.Ed25519, Base64URL.encode(x)).build().toJSONString();

        assertThrows(KeyException.class, () -> JWKBuilder.buildHMACKey("kid", jwk, JWSAlgorithm.HS256));
    }

    @Test
    void shouldRejectJwkSetMaterialForHmac() throws Exception {
        KeyPair keyPair = generateKeyPair(2048, JWSAlgorithm.RS256);
        String jwkSet = new JWKSet(new RSAKey.Builder((RSAPublicKey) keyPair.getPublic()).build()).toString();

        assertThrows(KeyException.class, () -> JWKBuilder.buildHMACKey("kid", jwkSet, JWSAlgorithm.HS256));
    }

    private static String openSshLine(String type, byte[] key) {
        byte[] typeBytes = type.getBytes(StandardCharsets.US_ASCII);
        ByteBuffer buffer = ByteBuffer.allocate(4 + typeBytes.length + 4 + key.length);
        buffer.putInt(typeBytes.length);
        buffer.put(typeBytes);
        buffer.putInt(key.length);
        buffer.put(key);
        return type + " " + Base64.getEncoder().encodeToString(buffer.array()) + " comment";
    }
}
