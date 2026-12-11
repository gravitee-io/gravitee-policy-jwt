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
