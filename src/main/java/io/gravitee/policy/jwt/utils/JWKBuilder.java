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

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import java.nio.charset.StandardCharsets;
import java.security.KeyException;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;

/**
 * @author Jeoffrey HAEYAERT (jeoffrey.haeyaert at graviteesource.com)
 * @author GraviteeSource Team
 */
public class JWKBuilder {

    public static JWK buildKey(String keyId, String keyValue, JWSAlgorithm alg) throws KeyException {
        if (JWSAlgorithm.Family.RSA.contains(alg)) {
            return buildRSAKey(keyId, keyValue, alg);
        } else if (JWSAlgorithm.Family.HMAC_SHA.contains(alg)) {
            return buildHMACKey(keyId, keyValue, alg);
        }

        throw new KeyException("Key algorithm not supported: " + alg.getName());
    }

    public static JWK buildRSAKey(String keyId, String keyValue, JWSAlgorithm alg) throws KeyException {
        final RSAPublicKey rsaPublicKey;

        if (keyValue.startsWith("ssh-rsa")) {
            rsaPublicKey = PublicKeyHelper.parsePublicKey(keyValue);
        } else {
            try {
                JWK jwk = JWK.parseFromPEMEncodedObjects(keyValue);
                rsaPublicKey = ((RSAKey) jwk).toRSAPublicKey();
            } catch (JOSEException e) {
                throw invalidKey(keyId, alg, e);
            }
        }

        if (rsaPublicKey != null) {
            return new RSAKey.Builder(rsaPublicKey).keyID(keyId).algorithm(alg).build();
        }

        throw invalidKey(keyId, alg);
    }

    public static JWK buildHMACKey(String keyId, String keyValue, JWSAlgorithm alg) throws KeyException {
        if (readsAsAsymmetricPublicKey(keyValue)) {
            throw invalidKey(keyId, alg);
        }
        byte[] key;
        try {
            key = Base64.getDecoder().decode(keyValue);
        } catch (IllegalArgumentException e) {
            key = keyValue.getBytes();
        }
        return new OctetSequenceKey.Builder(key).keyID(keyId).algorithm(alg).build();
    }

    public static boolean readsAsAsymmetricPublicKey(String keyValue) {
        if (keyValue == null) {
            return false;
        }
        String value = keyValue.trim();
        if (value.isEmpty()) {
            return false;
        }
        if (isOpenSshPublicKey(value)) {
            return true;
        }
        if (value.startsWith("ssh-rsa")) {
            try {
                if (PublicKeyHelper.parsePublicKey(value) != null) {
                    return true;
                }
            } catch (RuntimeException ignored) {
                // The RSA parser rejects this value.
            }
        }
        try {
            if (value.startsWith("{")) {
                if (value.contains("\"keys\"")) {
                    return JWKSet.parse(value).getKeys().stream().anyMatch(JWKBuilder::isAsymmetric);
                }
                return isAsymmetric(JWK.parse(value));
            }
            if (value.contains("-----BEGIN")) {
                return isAsymmetric(JWK.parseFromPEMEncodedObjects(value));
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isAsymmetric(JWK jwk) {
        return jwk instanceof RSAKey || jwk instanceof ECKey || jwk instanceof OctetKeyPair;
    }

    private static boolean isOpenSshPublicKey(String value) {
        int separator = value.indexOf(' ');
        if (separator <= 0) {
            return false;
        }
        String type = value.substring(0, separator);
        if (!(type.startsWith("ssh-") || type.startsWith("ecdsa-sha2-"))) {
            return false;
        }
        String remainder = value.substring(separator + 1).trim();
        int comment = remainder.indexOf(' ');
        String blob = comment < 0 ? remainder : remainder.substring(0, comment);
        try {
            byte[] decoded = Base64.getDecoder().decode(blob);
            if (decoded.length < 4) {
                return false;
            }
            int length = ((decoded[0] & 0xff) << 24) | ((decoded[1] & 0xff) << 16) | ((decoded[2] & 0xff) << 8) | (decoded[3] & 0xff);
            if (length <= 0 || decoded.length < 4 + length) {
                return false;
            }
            return type.equals(new String(decoded, 4, length, StandardCharsets.US_ASCII));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static KeyException invalidKey(String keyId, JWSAlgorithm alg) {
        return new KeyException(invalidKeyMessage(keyId, alg));
    }

    private static KeyException invalidKey(String keyId, JWSAlgorithm alg, Throwable cause) {
        return new KeyException(invalidKeyMessage(keyId, alg), cause);
    }

    private static String invalidKeyMessage(String keyId, JWSAlgorithm alg) {
        return "Invalid key (kid: " + keyId + ", alg: " + alg.getName() + ")";
    }
}
