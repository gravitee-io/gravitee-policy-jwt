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
package io.gravitee.policy.jwt.revocation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.mockito.Mockito.*;

import com.nimbusds.jwt.JWTClaimsSet;
import io.gravitee.gateway.reactive.api.context.base.BaseExecutionContext;
import io.gravitee.node.api.configuration.Configuration;
import io.gravitee.policy.helpers.SelfSignedHttpsServer;
import io.gravitee.policy.jwt.configuration.RevocationCheckConfiguration;
import io.gravitee.policy.jwt.configuration.SslConfiguration;
import io.vertx.rxjava3.core.Vertx;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class RevocationCheckerFactoryTest {

    @Mock
    private BaseExecutionContext ctx;

    @Mock
    private Vertx vertx;

    @Mock
    private Configuration configuration;

    @org.junit.jupiter.api.BeforeEach
    void stubExecutionContextLogger() {
        org.mockito.Mockito.lenient()
            .when(ctx.withLogger(org.mockito.ArgumentMatchers.any()))
            .thenReturn(org.slf4j.LoggerFactory.getLogger(getClass()));
    }

    @Test
    void should_create_revocation_check_without_cache_when_configuration_invalid() {
        RevocationCheckConfiguration config = new RevocationCheckConfiguration(true, null, null, null, null, null, false, false, null);

        RevocationChecker result = RevocationCheckerFactory.create(config, ctx);

        assertThat(result).isNotNull();
        verifyNoInteractions(ctx);
        verifyNoInteractions(vertx);
    }

    @Test
    void should_create_content_retriever_with_correct_parameters() {
        when(ctx.getComponent(Vertx.class)).thenReturn(vertx);
        when(ctx.getComponent(Configuration.class)).thenReturn(configuration);

        RevocationCheckConfiguration config = new RevocationCheckConfiguration(
            true,
            null,
            "https://url.com",
            null,
            null,
            null,
            false,
            false,
            null
        );

        RevocationChecker result = RevocationCheckerFactory.create(config, ctx);

        assertThat(result).isNotNull();
        verify(ctx).getComponent(Vertx.class);
        verify(ctx).getComponent(Configuration.class);
    }

    @Nested
    class Tls {

        private static final String REVOKED_JTI = "revoked-jti";

        private io.vertx.rxjava3.core.Vertx realVertx;
        private SelfSignedHttpsServer server;

        @BeforeEach
        void setUp() throws Exception {
            realVertx = io.vertx.rxjava3.core.Vertx.vertx();
            server = SelfSignedHttpsServer.serving(REVOKED_JTI + "\n", "text/plain");
            lenient().when(ctx.getComponent(Vertx.class)).thenReturn(realVertx);
        }

        @AfterEach
        void tearDown() throws Exception {
            server.close();
            realVertx.close().blockingAwait();
        }

        @Test
        void should_load_the_revocation_list_with_the_revocation_check_trust_store() throws Exception {
            RevocationChecker checker = RevocationCheckerFactory.create(revocationCheck(trustingTheServer()), ctx);

            await()
                .atMost(10, TimeUnit.SECONDS)
                .until(() -> checker.isRevoked(token(REVOKED_JTI)));
        }

        @Test
        void should_not_share_the_revocation_list_loaded_with_other_tls_settings() throws Exception {
            RevocationChecker trusting = RevocationCheckerFactory.create(revocationCheck(trustingTheServer()), ctx);
            await()
                .atMost(10, TimeUnit.SECONDS)
                .until(() -> trusting.isRevoked(token(REVOKED_JTI)));

            RevocationChecker byDefault = RevocationCheckerFactory.create(revocationCheck(new SslConfiguration()), ctx);

            assertThat(byDefault.isRevoked(token(REVOKED_JTI))).isFalse();
        }

        private SslConfiguration trustingTheServer() {
            return new SslConfiguration(
                false,
                new SslConfiguration.TrustStore(SslConfiguration.TrustStoreType.PEM, server.certificatePath(), null, null)
            );
        }

        private RevocationCheckConfiguration revocationCheck(SslConfiguration ssl) {
            RevocationCheckConfiguration config = new RevocationCheckConfiguration(
                true,
                null,
                server.url("/revoked.txt"),
                null,
                null,
                null,
                false,
                false,
                null
            );
            config.setSsl(ssl);
            return config;
        }

        private static JWTClaimsSet token(String jti) {
            return new JWTClaimsSet.Builder().jwtID(jti).build();
        }
    }
}
