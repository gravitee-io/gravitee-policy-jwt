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
package io.gravitee.policy.jwt.configuration;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * TLS settings used when keys or the revocation list are fetched over HTTPS. By default the server certificate is
 * validated against the JVM default trust store.
 */
@NoArgsConstructor
@AllArgsConstructor
@Getter
@Setter
public class SslConfiguration {

    /**
     * Accept any server certificate. Off by default; a warning is logged when it is on.
     */
    private boolean trustAll = false;

    /**
     * Trust store used to validate the server certificate instead of the JVM default one.
     */
    private TrustStore trustStore = new TrustStore();

    /**
     * A copy in which {@code null} values are replaced by the defaults: no trust store and {@code null} type both mean
     * {@link TrustStoreType#NONE}. The HTTP client and the shared caches read the settings through it, so that they
     * always agree on what a set of settings is.
     */
    public static SslConfiguration normalized(SslConfiguration configuration) {
        SslConfiguration ssl = configuration == null ? new SslConfiguration() : configuration;
        TrustStore trustStore = ssl.getTrustStore() == null ? new TrustStore() : ssl.getTrustStore();
        TrustStoreType type = trustStore.getType() == null ? TrustStoreType.NONE : trustStore.getType();
        return new SslConfiguration(
            ssl.isTrustAll(),
            new TrustStore(type, trustStore.getPath(), trustStore.getContent(), trustStore.getPassword())
        );
    }

    /**
     * Identifies the TLS settings in shared caches, so that what one set of settings retrieved is never served to
     * another. {@code null} values count as the defaults. Only a digest is returned: no content or password in clear.
     */
    public static String cacheKey(SslConfiguration configuration) {
        SslConfiguration ssl = normalized(configuration);
        TrustStore trustStore = ssl.getTrustStore();
        StringBuilder fields = new StringBuilder();
        for (String field : new String[] {
            String.valueOf(ssl.isTrustAll()),
            trustStore.getType().name(),
            trustStore.getPath(),
            trustStore.getContent(),
            trustStore.getPassword(),
        }) {
            // Length-prefixed, so that no two different sets of fields give the same input.
            fields.append(field == null ? -1 : field.length()).append(':').append(field == null ? "" : field).append(';');
        }
        try {
            return HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(fields.toString().getBytes(StandardCharsets.UTF_8))
            );
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    public enum TrustStoreType {
        /**
         * Use the JVM default trust store.
         */
        NONE,
        PEM,
        JKS,
        PKCS12,
    }

    @NoArgsConstructor
    @AllArgsConstructor
    @Getter
    @Setter
    public static class TrustStore {

        private TrustStoreType type = TrustStoreType.NONE;

        /**
         * Path to the trust store file on the gateway.
         */
        private String path;

        /**
         * Inline trust store: the PEM certificates, or the base64-encoded JKS / PKCS12 file.
         */
        private String content;

        /**
         * Password of a JKS / PKCS12 trust store.
         */
        private String password;
    }
}
