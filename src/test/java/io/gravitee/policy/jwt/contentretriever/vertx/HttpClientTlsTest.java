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
import io.vertx.core.http.HttpClientOptions;
import io.vertx.core.net.PemTrustOptions;
import java.net.URL;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class HttpClientTlsTest {

    @Test
    void should_validate_certificates_by_default_for_https_urls() throws Exception {
        HttpClientOptions options = new HttpClientOptions();

        HttpClientTls.apply(options, null, new URL("https://idp.example.com/jwks.json"));

        assertThat(options.isSsl()).isTrue();
        assertThat(options.isTrustAll()).isFalse();
        assertThat(options.getTrustOptions()).isNull();
        assertThat(options.isVerifyHost()).isTrue();
    }

    @Test
    void should_leave_http_urls_untouched() throws Exception {
        HttpClientOptions options = new HttpClientOptions();
        SslConfiguration trustAll = new SslConfiguration();
        trustAll.setTrustAll(true);

        HttpClientTls.apply(options, trustAll, new URL("http://idp.example.com/jwks.json"));

        assertThat(options.isSsl()).isFalse();
        assertThat(options.isTrustAll()).isFalse();
    }

    @Test
    void should_trust_all_only_when_asked() throws Exception {
        HttpClientOptions options = new HttpClientOptions();
        SslConfiguration trustAll = new SslConfiguration();
        trustAll.setTrustAll(true);

        HttpClientTls.apply(options, trustAll, new URL("https://idp.example.com/jwks.json"));

        assertThat(options.isTrustAll()).isTrue();
    }

    @Test
    void should_use_the_configured_trust_store() throws Exception {
        HttpClientOptions options = new HttpClientOptions();

        HttpClientTls.apply(
            options,
            new SslConfiguration(false, new SslConfiguration.TrustStore(TrustStoreType.PEM, "/certs/ca.pem", null, null)),
            new URL("https://idp.example.com/jwks.json")
        );

        assertThat(options.isTrustAll()).isFalse();
        assertThat(options.getTrustOptions()).isInstanceOf(PemTrustOptions.class);
        assertThat(((PemTrustOptions) options.getTrustOptions()).getCertPaths()).containsExactly("/certs/ca.pem");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = { " " })
    void should_refuse_a_trust_store_without_path_or_content(String path) {
        HttpClientOptions options = new HttpClientOptions();

        assertThatThrownBy(() ->
            HttpClientTls.apply(
                options,
                new SslConfiguration(false, new SslConfiguration.TrustStore(TrustStoreType.JKS, path, " ", null)),
                new URL("https://idp.example.com/jwks.json")
            )
        ).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void should_accept_an_incomplete_trust_store_when_trust_all_is_on() throws Exception {
        HttpClientOptions options = new HttpClientOptions();

        HttpClientTls.apply(
            options,
            new SslConfiguration(true, new SslConfiguration.TrustStore(TrustStoreType.PEM, null, null, null)),
            new URL("https://idp.example.com/jwks.json")
        );

        assertThat(options.isTrustAll()).isTrue();
    }
}
