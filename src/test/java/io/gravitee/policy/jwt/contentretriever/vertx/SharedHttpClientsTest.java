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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

import io.gravitee.policy.jwt.configuration.SslConfiguration;
import io.gravitee.policy.jwt.configuration.SslConfiguration.TrustStoreType;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.RequestOptions;
import io.vertx.core.internal.CloseFuture;
import io.vertx.core.internal.VertxInternal;
import io.vertx.core.net.ProxyOptions;
import java.lang.reflect.Field;
import java.net.URL;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class SharedHttpClientsTest {

    private Vertx vertx;

    @BeforeEach
    void setUp() {
        vertx = Vertx.vertx();
    }

    @AfterEach
    void tearDown() {
        SharedHttpClients.reset();
        vertx.close();
    }

    @Test
    void should_return_the_same_client_for_identical_options() throws Exception {
        URL url = new URL("https://idp.example.com/jwks.json");

        assertThat(SharedHttpClients.get(vertx, null, false, 1000, null, url)).isSameAs(
            SharedHttpClients.get(vertx, null, false, 1000, null, url)
        );
    }

    @Test
    void should_return_the_same_client_for_two_urls_with_the_same_scheme() throws Exception {
        assertThat(SharedHttpClients.get(vertx, null, false, 1000, null, new URL("https://a.example.com/jwks.json"))).isSameAs(
            SharedHttpClients.get(vertx, null, false, 1000, null, new URL("HTTPS://b.example.com/other.json"))
        );
    }

    @Test
    void should_return_distinct_clients_when_ssl_timeout_or_proxy_differ() throws Exception {
        URL http = new URL("http://idp.example.com/jwks.json");
        URL https = new URL("https://idp.example.com/jwks.json");

        HttpClient reference = SharedHttpClients.get(vertx, null, false, 1000, null, http);

        assertThat(SharedHttpClients.get(vertx, null, false, 1000, null, https)).isNotSameAs(reference);
        assertThat(SharedHttpClients.get(vertx, null, false, 2000, null, http)).isNotSameAs(reference);
        assertThat(SharedHttpClients.get(vertx, null, true, 1000, null, http)).isNotSameAs(reference);
    }

    @Test
    void should_create_a_new_client_after_eviction() throws Exception {
        URL url = new URL("http://idp.example.com/jwks.json");
        HttpClient first = SharedHttpClients.get(vertx, null, false, 1000, null, url);

        SharedHttpClients.evict(first);

        assertThat(SharedHttpClients.get(vertx, null, false, 1000, null, url)).isNotSameAs(first);
    }

    @Test
    void should_return_distinct_clients_when_tls_settings_differ() throws Exception {
        URL https = new URL("https://idp.example.com/jwks.json");

        HttpClient reference = SharedHttpClients.get(vertx, null, false, 1000, null, https);

        assertThat(SharedHttpClients.get(vertx, null, false, 1000, trustAll(), https)).isNotSameAs(reference);
        assertThat(SharedHttpClients.get(vertx, null, false, 1000, pem("/certs/a.pem"), https)).isNotSameAs(reference);
        assertThat(SharedHttpClients.get(vertx, null, false, 1000, pem("/certs/b.pem"), https)).isNotSameAs(
            SharedHttpClients.get(vertx, null, false, 1000, pem("/certs/a.pem"), https)
        );
    }

    @Test
    void should_return_the_same_client_for_equal_tls_settings() throws Exception {
        URL https = new URL("https://idp.example.com/jwks.json");

        assertThat(SharedHttpClients.get(vertx, null, false, 1000, pem("/certs/a.pem"), https)).isSameAs(
            SharedHttpClients.get(vertx, null, false, 1000, pem("/certs/a.pem"), https)
        );
        assertThat(SharedHttpClients.get(vertx, null, false, 1000, null, https)).isSameAs(
            SharedHttpClients.get(vertx, null, false, 1000, new SslConfiguration(), https)
        );
    }

    @Test
    void should_ignore_tls_settings_for_http_urls() throws Exception {
        URL http = new URL("http://idp.example.com/jwks.json");

        assertThat(SharedHttpClients.get(vertx, null, false, 1000, trustAll(), http)).isSameAs(
            SharedHttpClients.get(vertx, null, false, 1000, null, http)
        );
    }

    @Test
    void should_keep_the_client_key_when_the_configuration_changes_afterwards() throws Exception {
        URL https = new URL("https://idp.example.com/jwks.json");
        SslConfiguration ssl = pem("/certs/a.pem");
        HttpClient first = SharedHttpClients.get(vertx, null, false, 1000, ssl, https);

        ssl.getTrustStore().setPath("/certs/b.pem");

        assertThat(SharedHttpClients.get(vertx, null, false, 1000, pem("/certs/a.pem"), https)).isSameAs(first);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = { " " })
    void should_refuse_a_trust_store_without_path_or_content(String path) throws Exception {
        URL https = new URL("https://idp.example.com/jwks.json");

        assertThatThrownBy(() -> SharedHttpClients.get(vertx, null, false, 1000, pem(path), https)).isInstanceOf(
            IllegalArgumentException.class
        );
    }

    @Test
    void should_accept_an_incomplete_trust_store_when_trust_all_is_on() throws Exception {
        URL https = new URL("https://idp.example.com/jwks.json");
        SslConfiguration ssl = pem(null);
        ssl.setTrustAll(true);

        assertThat(SharedHttpClients.get(vertx, null, false, 1000, ssl, https)).isNotNull();
    }

    @Nested
    class IdleClients {

        private final AtomicLong now = new AtomicLong();

        @BeforeEach
        void useFakeClock() {
            SharedHttpClients.clock = now::get;
        }

        @Test
        void should_close_and_replace_a_client_unused_for_longer_than_the_idle_timeout() throws Exception {
            URL url = new URL("https://idp.example.com/jwks.json");
            HttpClient first = SharedHttpClients.get(vertx, null, false, 1000, pem("/certs/a.pem"), url);

            now.addAndGet(SharedHttpClients.IDLE_TIMEOUT.plusMinutes(1).toNanos());

            assertThat(SharedHttpClients.get(vertx, null, false, 1000, pem("/certs/a.pem"), url)).isNotSameAs(first);
            assertClosed(first);
        }

        @Test
        void should_close_a_client_whose_settings_no_retrieval_uses_any_more() throws Exception {
            URL url = new URL("https://idp.example.com/jwks.json");
            HttpClient rotatedAway = SharedHttpClients.get(vertx, null, false, 1000, pem("/certs/old.pem"), url);

            now.addAndGet(SharedHttpClients.IDLE_TIMEOUT.plusMinutes(1).toNanos());
            SharedHttpClients.get(vertx, null, false, 1000, pem("/certs/new.pem"), url);

            assertClosed(rotatedAway);
        }

        @Test
        void should_release_closed_clients_from_the_vertx_instance() throws Exception {
            URL url = new URL("https://idp.example.com/jwks.json");
            int before = clientsHeldBy(vertx);

            // Every fetch comes after the idle timeout: each one closes the previous client and creates a new one.
            for (int i = 0; i < 100; i++) {
                SharedHttpClients.get(vertx, null, false, 1000, null, url);
                now.addAndGet(SharedHttpClients.IDLE_TIMEOUT.plusMinutes(1).toNanos());
            }

            await()
                .atMost(5, TimeUnit.SECONDS)
                .until(() -> clientsHeldBy(vertx) - before <= 1);
        }

        @Test
        void should_keep_a_client_used_within_the_idle_timeout() throws Exception {
            URL url = new URL("https://idp.example.com/jwks.json");
            HttpClient first = SharedHttpClients.get(vertx, null, false, 1000, null, url);
            long almostIdle = SharedHttpClients.IDLE_TIMEOUT.minusMinutes(10).toNanos();

            now.addAndGet(almostIdle);
            assertThat(SharedHttpClients.get(vertx, null, false, 1000, null, url)).isSameAs(first);
            // Idle for less than the timeout since the last use, although longer than that since the creation.
            now.addAndGet(almostIdle);
            assertThat(SharedHttpClients.get(vertx, null, false, 1000, null, url)).isSameAs(first);
        }
    }

    @Nested
    class ClientName {

        private static final SslConfiguration DEFAULT_TLS = new SslConfiguration();

        @Test
        void should_be_the_same_for_the_same_options() {
            assertThat(SharedHttpClients.clientName(1000, proxy("proxy.example.com"), pem("/certs/a.pem"))).isEqualTo(
                SharedHttpClients.clientName(1000, proxy("proxy.example.com"), pem("/certs/a.pem"))
            );
        }

        @Test
        void should_differ_when_any_option_differs() {
            String reference = SharedHttpClients.clientName(1000, null, DEFAULT_TLS);

            assertThat(
                List.of(
                    SharedHttpClients.clientName(2000, null, DEFAULT_TLS),
                    SharedHttpClients.clientName(1000, proxy("proxy.example.com"), DEFAULT_TLS),
                    SharedHttpClients.clientName(1000, null, null),
                    SharedHttpClients.clientName(1000, null, trustAll()),
                    SharedHttpClients.clientName(1000, null, pem("/certs/a.pem"))
                )
            ).doesNotContain(reference);
            assertThat(SharedHttpClients.clientName(1000, proxy("a.example.com"), DEFAULT_TLS)).isNotEqualTo(
                SharedHttpClients.clientName(1000, proxy("b.example.com"), DEFAULT_TLS)
            );
        }

        @Test
        void should_not_contain_secrets() {
            ProxyOptions proxy = proxy("proxy.example.com").setPassword("proxy-secret");
            SslConfiguration ssl = new SslConfiguration(
                false,
                new SslConfiguration.TrustStore(TrustStoreType.JKS, null, "inline-store", "store-secret")
            );

            assertThat(SharedHttpClients.clientName(1000, proxy, ssl)).doesNotContain("proxy-secret", "inline-store", "store-secret");
        }

        private static ProxyOptions proxy(String host) {
            return new ProxyOptions().setHost(host).setPort(3128);
        }
    }

    /**
     * How many closeables the Vert.x instance holds until it is closed. Vert.x has no public API for it, so this reads
     * its internal state: if a Vert.x upgrade changes it, this fails instead of passing silently.
     */
    private static int clientsHeldBy(Vertx vertx) throws Exception {
        CloseFuture closeFuture = ((VertxInternal) vertx).closeFuture();
        Field children = CloseFuture.class.getDeclaredField("children");
        children.setAccessible(true);
        synchronized (closeFuture) {
            Map<?, ?> held = (Map<?, ?>) children.get(closeFuture);
            return held == null ? 0 : held.size();
        }
    }

    private static void assertClosed(HttpClient client) {
        // The same failure the retrievers recognise as a closed client, and retry on.
        assertThatThrownBy(() -> client.request(new RequestOptions().setAbsoluteURI("http://localhost:1/")))
            .isInstanceOf(IllegalStateException.class)
            .matches(SharedHttpClients::isClientClosed);
    }

    private static SslConfiguration trustAll() {
        SslConfiguration ssl = new SslConfiguration();
        ssl.setTrustAll(true);
        return ssl;
    }

    private static SslConfiguration pem(String path) {
        return new SslConfiguration(false, new SslConfiguration.TrustStore(TrustStoreType.PEM, path, null, null));
    }
}
