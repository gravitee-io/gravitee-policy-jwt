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

import io.gravitee.policy.jwt.configuration.SslConfiguration;
import io.gravitee.policy.jwt.configuration.SslConfiguration.TrustStoreType;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpClient;
import java.net.URL;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class SharedHttpClientsTest {

    private Vertx vertx;

    @BeforeEach
    void setUp() {
        vertx = Vertx.vertx();
    }

    @AfterEach
    void tearDown() {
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

    @Test
    void should_refuse_a_trust_store_without_path_or_content() throws Exception {
        URL https = new URL("https://idp.example.com/jwks.json");

        assertThatThrownBy(() -> SharedHttpClients.get(vertx, null, false, 1000, pem(null), https)).isInstanceOf(
            IllegalArgumentException.class
        );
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
