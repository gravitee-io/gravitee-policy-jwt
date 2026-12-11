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
package io.gravitee.policy.jwt.contentretriever.vertx;

import io.gravitee.policy.jwt.configuration.SslConfiguration;
import io.gravitee.policy.jwt.configuration.SslConfiguration.TrustStoreType;
import io.gravitee.policy.jwt.utils.UrlRedactor;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpClientOptions;
import io.vertx.core.net.JksOptions;
import io.vertx.core.net.KeyStoreOptionsBase;
import io.vertx.core.net.PemTrustOptions;
import io.vertx.core.net.PfxOptions;
import java.net.URL;
import java.util.Base64;
import lombok.extern.slf4j.Slf4j;

/**
 * Applies the TLS settings of a retrieval to the options of the HTTP client that performs it.
 */
@Slf4j
public final class HttpClientTls {

    private static final String HTTPS_SCHEME = "https";

    private HttpClientTls() {}

    /**
     * For an https URL, enables TLS and validates the server certificate against the configured trust store, or the
     * JVM default one. Does nothing for an http URL.
     *
     * @throws IllegalArgumentException when the trust store is incomplete.
     */
    public static void apply(HttpClientOptions options, SslConfiguration configuration, URL url) {
        if (!HTTPS_SCHEME.equalsIgnoreCase(url.getProtocol())) {
            return;
        }

        SslConfiguration ssl = configuration == null ? new SslConfiguration() : configuration;
        SslConfiguration.TrustStore trustStore = ssl.getTrustStore() == null ? new SslConfiguration.TrustStore() : ssl.getTrustStore();
        TrustStoreType type = trustStore.getType() == null ? TrustStoreType.NONE : trustStore.getType();
        options.setSsl(true);

        if (ssl.isTrustAll()) {
            log.warn(
                "JWTPlugin trusts all certificates when retrieving resource [{}]: the server certificate is not validated. Configure a trust store instead of trustAll.",
                UrlRedactor.redact(url.toString())
            );
            options.setTrustAll(true);
            return;
        }

        if (type == TrustStoreType.NONE) {
            return;
        }

        String path = trustStore.getPath();
        String content = trustStore.getContent();
        if (isBlank(path) && isBlank(content)) {
            throw new IllegalArgumentException("JWTPlugin " + type + " trust store requires a path or a content");
        }

        switch (type) {
            case PEM -> options.setTrustOptions(
                isBlank(path) ? new PemTrustOptions().addCertValue(Buffer.buffer(content)) : new PemTrustOptions().addCertPath(path)
            );
            case JKS -> options.setTrustOptions(keyStore(new JksOptions(), path, content, trustStore.getPassword()));
            case PKCS12 -> options.setTrustOptions(keyStore(new PfxOptions(), path, content, trustStore.getPassword()));
            default -> throw new IllegalArgumentException("JWTPlugin unsupported trust store type " + type);
        }
    }

    private static <T extends KeyStoreOptionsBase> T keyStore(T options, String path, String content, String password) {
        if (isBlank(path)) {
            options.setValue(Buffer.buffer(Base64.getMimeDecoder().decode(content)));
        } else {
            options.setPath(path);
        }
        options.setPassword(password);
        return options;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
