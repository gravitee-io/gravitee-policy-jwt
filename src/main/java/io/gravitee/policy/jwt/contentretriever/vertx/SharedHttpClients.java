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
import io.vertx.core.net.ProxyOptions;
import io.vertx.core.net.TrustOptions;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
import lombok.CustomLog;

/**
 * Shares Vert.x HTTP clients between content retrievals. A client is bound to the Vert.x context that was current
 * when it was created, and a closed client stays referenced by that context. Creating (and closing) one client per
 * fetch therefore grows the heap on every fetch; clients are created once per distinct set of options and reused.
 * <p>
 * A client that no retrieval has used for {@link #IDLE_TIMEOUT} is closed and dropped, so that options no plan uses
 * any more (an old inline trust store or password, an undeployed plan) don't keep a client and its pool forever.
 * Clients are created as shared, named Vert.x clients: on Vert.x 5.0.x, closing a plain client doesn't release it
 * from the Vert.x instance, whereas closing the last reference to a shared one does. The name is derived from every
 * option that shapes the client, because clients with the same name share one underlying client.
 */
@CustomLog
public final class SharedHttpClients {

    private static final String HTTPS_SCHEME = "https";

    /**
     * Max HTTP/1 connections per host. The default of 5 is too low once every plan using the same identity provider
     * shares one client: concurrent key refreshes would wait for a connection and hit the request timeout.
     */
    private static final int HTTP1_MAX_POOL_SIZE = 50;

    /**
     * Far longer than any fetch (timeouts are in seconds), and than the JWKS cache refresh (5 minutes), so a client
     * is only closed when no plan has used it for a long time.
     */
    static final Duration IDLE_TIMEOUT = Duration.ofHours(1);

    private static final long SWEEP_INTERVAL_NANOS = Duration.ofMinutes(1).toNanos();

    private static final Map<Key, Entry> CLIENTS = new ConcurrentHashMap<>();

    /**
     * When the next sweep for idle clients is due, or {@code null} before the first one.
     */
    private static final AtomicReference<Long> NEXT_SWEEP = new AtomicReference<>();

    /**
     * Current time in nanoseconds. Replaced by tests only.
     */
    static LongSupplier clock = System::nanoTime;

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
        long now = clock.getAsLong();
        closeIdleClients(now);
        // compute() runs atomically per key: a client is either marked as used here or dropped by closeIdleClients,
        // never handed out while it is being dropped.
        return CLIENTS.compute(new Key(vertx, configuration, useSystemProxy, connectTimeout, tls), (key, entry) ->
            entry == null ? new Entry(create(key, url), now) : entry.usedAt(now)
        ).client();
    }

    /**
     * A client is closed together with the Vert.x context that created it. Drop it from the registry so that the next
     * call creates a new one instead of handing out a closed client forever.
     */
    public static void evict(HttpClient client) {
        CLIENTS.values().removeIf(cached -> cached.client() == client);
    }

    private static void closeIdleClients(long now) {
        Long next = NEXT_SWEEP.get();
        if ((next != null && now - next < 0) || !NEXT_SWEEP.compareAndSet(next, now + SWEEP_INTERVAL_NANOS)) {
            return;
        }
        long idleTimeout = IDLE_TIMEOUT.toNanos();
        for (Key key : CLIENTS.keySet()) {
            HttpClient[] idle = new HttpClient[1];
            CLIENTS.computeIfPresent(key, (k, entry) -> {
                if (now - entry.lastUsed() < idleTimeout) {
                    return entry;
                }
                idle[0] = entry.client();
                return null;
            });
            if (idle[0] != null) {
                idle[0].close();
            }
        }
    }

    /**
     * Resets the registry. Tests only.
     */
    static void reset() {
        CLIENTS.values().forEach(entry -> entry.client().close());
        CLIENTS.clear();
        NEXT_SWEEP.set(null);
        clock = System::nanoTime;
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

        options
            .setShared(true)
            .setName(
                clientName(options.getConnectTimeout(), options.getProxyOptions(), key.tls() == null ? null : key.tls().toConfiguration())
            );
        return key.vertx().createHttpClient(options, new PoolOptions().setHttp1MaxSize(HTTP1_MAX_POOL_SIZE));
    }

    /**
     * Name of the shared Vert.x client for these options. Two sets of options give the same name only when they build
     * the same client. A digest, so that no proxy password, trust store content or password appears in it.
     *
     * @param ssl {@code null} for an http URL.
     */
    static String clientName(int connectTimeout, ProxyOptions proxyOptions, SslConfiguration ssl) {
        String options =
            "connectTimeout=" +
            connectTimeout +
            ";proxy=" +
            (proxyOptions == null ? "none" : proxyOptions.toJson().encode()) +
            ";tls=" +
            (ssl == null ? "none" : SslConfiguration.cacheKey(ssl));
        try {
            return (
                "gravitee-policy-jwt-" +
                HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(options.getBytes(StandardCharsets.UTF_8)))
            );
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    private record Entry(HttpClient client, long lastUsed) {
        Entry usedAt(long now) {
            return new Entry(client, now);
        }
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
            SslConfiguration ssl = SslConfiguration.normalized(configuration);
            SslConfiguration.TrustStore trustStore = ssl.getTrustStore();
            TrustStoreType type = trustStore.getType();
            Tls tls = new Tls(ssl.isTrustAll(), type, trustStore.getPath(), trustStore.getContent(), trustStore.getPassword());
            if (!tls.trustAll() && type != TrustStoreType.NONE && isBlank(tls.path()) && isBlank(tls.content())) {
                throw new IllegalArgumentException("JWTPlugin " + type + " trust store requires a path or a content");
            }
            return tls;
        }

        SslConfiguration toConfiguration() {
            return new SslConfiguration(trustAll, new SslConfiguration.TrustStore(type, path, content, password));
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
