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

import io.gravitee.node.api.configuration.Configuration;
import io.gravitee.node.vertx.proxy.VertxProxyOptionsUtils;
import io.gravitee.policy.jwt.configuration.SslConfiguration;
import io.gravitee.policy.jwt.configuration.SslConfiguration.TrustStoreType;
import io.gravitee.policy.jwt.utils.UrlRedactor;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.HttpClientOptions;
import io.vertx.core.http.PoolOptions;
import io.vertx.core.net.JksOptions;
import io.vertx.core.net.KeyStoreOptionsBase;
import io.vertx.core.net.PemTrustOptions;
import io.vertx.core.net.PfxOptions;
import io.vertx.core.net.TrustOptions;
import java.net.URL;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import lombok.CustomLog;

/**
 * Shares Vert.x HTTP clients between content retrievals. A client is bound to the Vert.x context that was current
 * when it was created, and a closed client stays referenced by that context. Creating (and closing) one client per
 * fetch therefore grows the heap on every fetch; clients are created once per distinct set of options and reused.
 */
@CustomLog
public final class SharedHttpClients {

    private static final String HTTPS_SCHEME = "https";

    /**
     * Max HTTP/1 connections per host. The default of 5 is too low once every plan using the same identity provider
     * shares one client: concurrent key refreshes would wait for a connection and hit the request timeout.
     */
    private static final int HTTP1_MAX_POOL_SIZE = 50;

    // Bounded in practice: one Vert.x instance and a handful of distinct option sets.
    private static final Map<Key, HttpClient> CLIENTS = new ConcurrentHashMap<>();

    private SharedHttpClients() {}

    /**
     * @throws IllegalArgumentException when the URL is an https one and the trust store is incomplete.
     */
    public static HttpClient get(
        Vertx vertx,
        Configuration configuration,
        boolean useSystemProxy,
        int connectTimeout,
        SslConfiguration sslConfiguration,
        URL url
    ) {
        // TLS settings only matter for https URLs: http ones keep sharing a single client whatever they are.
        Tls tls = HTTPS_SCHEME.equalsIgnoreCase(url.getProtocol()) ? Tls.of(sslConfiguration) : null;
        return CLIENTS.computeIfAbsent(new Key(vertx, configuration, useSystemProxy, connectTimeout, tls), key -> create(key, url));
    }

    /**
     * A client is closed together with the Vert.x context that created it. Drop it from the registry so that the next
     * call creates a new one instead of handing out a closed client forever.
     */
    public static void evict(HttpClient client) {
        CLIENTS.values().removeIf(cached -> cached == client);
    }

    public static boolean isClientClosed(Throwable throwable) {
        return throwable instanceof IllegalStateException && String.valueOf(throwable.getMessage()).toLowerCase().contains("closed");
    }

    private static HttpClient create(Key key, URL url) {
        HttpClientOptions options = new HttpClientOptions().setConnectTimeout(key.connectTimeout());

        if (key.useSystemProxy()) {
            try {
                options.setProxyOptions(VertxProxyOptionsUtils.buildProxyOptions(key.configuration()));
            } catch (Exception e) {
                log.warn(
                    "JWTPlugin requires a system proxy to be defined to retrieve resource [{}] but some configurations are missing or not well defined: {}",
                    UrlRedactor.redact(url.toString()),
                    e.getMessage()
                );
                log.warn("Ignoring system proxy");
            }
        }

        if (key.tls() != null) {
            options.setSsl(true);
            if (key.tls().trustAll()) {
                log.warn(
                    "JWTPlugin trusts all certificates when retrieving resource [{}]: the server certificate is not validated. Configure a trust store instead of trustAll.",
                    UrlRedactor.redact(url.toString())
                );
                options.setTrustAll(true);
            } else if (key.tls().trustOptions() != null) {
                options.setTrustOptions(key.tls().trustOptions());
            }
        }

        return key.vertx().createHttpClient(options, new PoolOptions().setHttp1MaxSize(HTTP1_MAX_POOL_SIZE));
    }

    /**
     * @param tls {@code null} for an http URL.
     */
    private record Key(Vertx vertx, Configuration configuration, boolean useSystemProxy, int connectTimeout, Tls tls) {}

    /**
     * Immutable copy of the TLS settings, so that a later change to the (mutable) configuration can't alter a key.
     */
    private record Tls(boolean trustAll, TrustStoreType type, String path, String content, String password) {
        static Tls of(SslConfiguration configuration) {
            SslConfiguration ssl = configuration == null ? new SslConfiguration() : configuration;
            SslConfiguration.TrustStore trustStore = ssl.getTrustStore() == null ? new SslConfiguration.TrustStore() : ssl.getTrustStore();
            TrustStoreType type = trustStore.getType() == null ? TrustStoreType.NONE : trustStore.getType();
            Tls tls = new Tls(ssl.isTrustAll(), type, trustStore.getPath(), trustStore.getContent(), trustStore.getPassword());
            if (!tls.trustAll() && type != TrustStoreType.NONE && isBlank(tls.path()) && isBlank(tls.content())) {
                throw new IllegalArgumentException("JWTPlugin " + type + " trust store requires a path or a content");
            }
            return tls;
        }

        /**
         * @return the trust options of the configured trust store, or {@code null} to use the JVM default one.
         */
        TrustOptions trustOptions() {
            return switch (type) {
                case NONE -> null;
                case PEM -> isBlank(path)
                    ? new PemTrustOptions().addCertValue(Buffer.buffer(content))
                    : new PemTrustOptions().addCertPath(path);
                case JKS -> keyStore(new JksOptions());
                case PKCS12 -> keyStore(new PfxOptions());
            };
        }

        private <T extends KeyStoreOptionsBase> T keyStore(T options) {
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

        /**
         * Never prints the trust store content or its password.
         */
        @Override
        public String toString() {
            return "Tls[trustAll=" + trustAll + ", type=" + type + ", path=" + path + "]";
        }
    }
}
