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

import static io.gravitee.policy.helpers.SelfSignedHttpsServer.TRUST_STORE_PASSWORD;
import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.gravitee.policy.helpers.SelfSignedHttpsServer;
import io.gravitee.policy.jwt.configuration.SslConfiguration;
import io.gravitee.policy.jwt.configuration.SslConfiguration.TrustStoreType;
import io.gravitee.policy.jwt.contentretriever.Content;
import io.gravitee.policy.v3.jwt.jwks.retriever.RetrieveOptions;
import io.reactivex.rxjava3.observers.TestObserver;
import io.vertx.rxjava3.core.Vertx;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;

class VertxContentRetrieverTlsTest {

    private static final String JWKS_JSON = "{\"keys\":[]}";

    private static SelfSignedHttpsServer server;
    private static SelfSignedHttpsServer otherServer;

    private Vertx vertx;

    @BeforeAll
    static void startServers() throws Exception {
        server = SelfSignedHttpsServer.serving(JWKS_JSON, "application/json");
        otherServer = SelfSignedHttpsServer.serving(JWKS_JSON, "application/json");
    }

    @AfterAll
    static void stopServers() throws Exception {
        server.close();
        otherServer.close();
    }

    @BeforeEach
    void setUp() {
        // A fresh Vert.x instance per test, so no test reuses a client (and its TLS settings) created by another one.
        vertx = Vertx.vertx();
    }

    @AfterEach
    void tearDown() {
        vertx.close().blockingAwait();
    }

    @Nested
    class Default {

        @Test
        void should_refuse_a_self_signed_certificate() {
            int served = server.servedRequests();

            retrieve(null).assertError(SelfSignedHttpsServer::isHandshakeFailure);

            assertThat(server.servedRequests()).isEqualTo(served);
        }

        @Test
        void should_refuse_a_self_signed_certificate_when_ssl_settings_are_empty() {
            int served = server.servedRequests();
            SslConfiguration ssl = new SslConfiguration();
            ssl.setTrustStore(null);

            retrieve(ssl).assertError(SelfSignedHttpsServer::isHandshakeFailure);

            assertThat(server.servedRequests()).isEqualTo(served);
        }
    }

    @Nested
    class TrustStore {

        @Test
        void should_accept_the_certificate_from_a_pem_file() {
            retrieve(trustStore(TrustStoreType.PEM, server.certificatePath(), null, null)).assertValue(content ->
                content.content().equals(JWKS_JSON)
            );
        }

        @Test
        void should_accept_the_certificate_from_an_inline_pem() throws Exception {
            retrieve(trustStore(TrustStoreType.PEM, null, server.certificatePem(), null)).assertValue(content ->
                content.content().equals(JWKS_JSON)
            );
        }

        @ParameterizedTest
        @ValueSource(strings = { "JKS", "PKCS12" })
        void should_accept_the_certificate_from_a_key_store_file(String type) throws Exception {
            String path = server.trustStoreFile(type).toString();

            retrieve(trustStore(TrustStoreType.valueOf(type), path, null, TRUST_STORE_PASSWORD)).assertValue(content ->
                content.content().equals(JWKS_JSON)
            );
        }

        @ParameterizedTest
        @ValueSource(strings = { "JKS", "PKCS12" })
        void should_accept_the_certificate_from_an_inline_base64_key_store(String type) throws Exception {
            String content = server.trustStoreBase64(type);

            retrieve(trustStore(TrustStoreType.valueOf(type), null, content, TRUST_STORE_PASSWORD)).assertValue(c ->
                c.content().equals(JWKS_JSON)
            );
        }

        @Test
        void should_refuse_a_certificate_the_trust_store_does_not_contain() {
            int served = otherServer.servedRequests();

            retrieve(trustStore(TrustStoreType.PEM, server.certificatePath(), null, null), otherServer).assertError(
                SelfSignedHttpsServer::isHandshakeFailure
            );

            assertThat(otherServer.servedRequests()).isEqualTo(served);
        }

        @Test
        void should_refuse_a_trusted_certificate_issued_for_another_host() {
            int served = server.servedRequests();

            retrieve(trustStore(TrustStoreType.PEM, server.certificatePath(), null, null), server.urlByIpAddress("/jwks.json")).assertError(
                SelfSignedHttpsServer::isHandshakeFailure
            );

            assertThat(server.servedRequests()).isEqualTo(served);
        }

        @Test
        void should_use_the_pem_path_when_both_path_and_content_are_set() {
            retrieve(trustStore(TrustStoreType.PEM, server.certificatePath(), "not a certificate", null)).assertValue(content ->
                content.content().equals(JWKS_JSON)
            );
        }

        @ParameterizedTest
        @ValueSource(strings = { "JKS", "PKCS12" })
        void should_use_the_key_store_path_when_both_path_and_content_are_set(String type) throws Exception {
            String path = server.trustStoreFile(type).toString();

            retrieve(trustStore(TrustStoreType.valueOf(type), path, "bm90IGEga2V5IHN0b3Jl", TRUST_STORE_PASSWORD)).assertValue(content ->
                content.content().equals(JWKS_JSON)
            );
        }

        @ParameterizedTest
        @ValueSource(strings = { "PEM", "JKS", "PKCS12" })
        void should_fail_when_the_trust_store_has_neither_path_nor_content(String type) {
            retrieve(trustStore(TrustStoreType.valueOf(type), " ", null, null)).assertError(IllegalArgumentException.class);
        }
    }

    @Nested
    class TrustAll {

        @ParameterizedTest
        @ValueSource(strings = { "PEM", "JKS", "PKCS12" })
        void should_ignore_an_incomplete_trust_store(String type) {
            SslConfiguration ssl = trustStore(TrustStoreType.valueOf(type), null, null, null);
            ssl.setTrustAll(true);

            retrieve(ssl).assertValue(content -> content.content().equals(JWKS_JSON));
        }

        @Test
        void should_accept_a_self_signed_certificate_and_log_a_warning() {
            SslConfiguration ssl = new SslConfiguration();
            ssl.setTrustAll(true);
            Logger logger = (Logger) LoggerFactory.getLogger(SharedHttpClients.class);
            ListAppender<ILoggingEvent> appender = new ListAppender<>();
            appender.start();
            logger.addAppender(appender);
            try {
                retrieve(ssl).assertValue(content -> content.content().equals(JWKS_JSON));
            } finally {
                logger.detachAppender(appender);
            }

            assertThat(appender.list).anyMatch(
                event -> event.getLevel() == Level.WARN && event.getFormattedMessage().contains("trusts all")
            );
        }

        @Test
        void should_not_let_retrievals_with_other_settings_trust_all_certificates() {
            SslConfiguration ssl = new SslConfiguration();
            ssl.setTrustAll(true);
            retrieve(ssl).assertValue(content -> content.content().equals(JWKS_JSON));
            int served = server.servedRequests();

            // Same Vert.x instance: a retrieval with the default settings must not reuse the trust-all client.
            retrieve(null).assertError(SelfSignedHttpsServer::isHandshakeFailure);

            assertThat(server.servedRequests()).isEqualTo(served);
        }

        @Test
        void should_not_log_a_warning_when_trust_all_is_off() {
            Logger logger = (Logger) LoggerFactory.getLogger(SharedHttpClients.class);
            ListAppender<ILoggingEvent> appender = new ListAppender<>();
            appender.start();
            logger.addAppender(appender);
            try {
                retrieve(trustStore(TrustStoreType.PEM, server.certificatePath(), null, null)).assertComplete();
            } finally {
                logger.detachAppender(appender);
            }

            assertThat(appender.list).noneMatch(event -> event.getFormattedMessage().contains("trusts all"));
        }
    }

    private static SslConfiguration trustStore(TrustStoreType type, String path, String content, String password) {
        return new SslConfiguration(false, new SslConfiguration.TrustStore(type, path, content, password));
    }

    private TestObserver<Content> retrieve(SslConfiguration ssl) {
        return retrieve(ssl, server);
    }

    private TestObserver<Content> retrieve(SslConfiguration ssl, SelfSignedHttpsServer target) {
        return retrieve(ssl, target.url("/jwks.json"));
    }

    private TestObserver<Content> retrieve(SslConfiguration ssl, String url) {
        return new VertxContentRetriever(vertx, null, RetrieveOptions.builder().ssl(ssl).build(), null)
            .retrieve(url)
            .test()
            .awaitDone(10, TimeUnit.SECONDS);
    }
}
