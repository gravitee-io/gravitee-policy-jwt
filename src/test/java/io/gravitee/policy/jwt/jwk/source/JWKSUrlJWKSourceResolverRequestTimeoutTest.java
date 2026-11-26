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
package io.gravitee.policy.jwt.jwk.source;

import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.ok;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.IThrowableProxy;
import ch.qos.logback.core.read.ListAppender;
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import com.nimbusds.jose.proc.SecurityContext;
import io.gravitee.node.api.configuration.Configuration;
import io.gravitee.policy.jwt.contentretriever.vertx.VertxContentRetriever;
import io.gravitee.policy.jwt.jwk.source.JWKSUrlJWKSourceResolver.ResolutionException;
import io.gravitee.policy.v3.jwt.jwks.retriever.RetrieveOptions;
import io.vertx.rxjava3.core.Vertx;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.slf4j.LoggerFactory;

@WireMockTest
class JWKSUrlJWKSourceResolverRequestTimeoutTest {

    private static final String JWKS_PATH = "/.well-known/jwks.json";

    private Vertx vertx;
    private Logger logger;
    private Level previousLevel;
    private ListAppender<ILoggingEvent> appender;

    @BeforeEach
    void init() {
        JWKSUrlJWKSourceResolver.cache.clear();
        JWKSUrlJWKSourceResolver.failures.clear();
        JWKSUrlJWKSourceResolver.loadings.clear();
        vertx = Vertx.vertx();
        logger = (Logger) LoggerFactory.getLogger(JWKSUrlJWKSourceResolver.class);
        previousLevel = logger.getLevel();
        logger.setLevel(Level.DEBUG);
        appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
    }

    @AfterEach
    void tearDown() {
        logger.detachAppender(appender);
        logger.setLevel(previousLevel);
        vertx.close().blockingAwait();
    }

    @Test
    void shouldKeepUrlQueryOutOfLogsAndFailureWhenRequestTimesOut(WireMockRuntimeInfo wmRuntimeInfo) {
        final String queryValue = UUID.randomUUID().toString();
        final String jwksUrl = wmRuntimeInfo.getHttpBaseUrl() + JWKS_PATH + "?token=" + queryValue;
        stubFor(get(urlPathEqualTo(JWKS_PATH)).willReturn(ok("{\"keys\":[]}").withFixedDelay(5_000)));
        final VertxContentRetriever contentRetriever = new VertxContentRetriever(
            vertx,
            Mockito.mock(Configuration.class),
            RetrieveOptions.builder().connectTimeout(1_000).requestTimeout(500L).build(),
            null
        );

        final Throwable retrieverError = catchThrowable(() -> contentRetriever.retrieve(jwksUrl).blockingGet());
        assertThat(messagesOf(retrieverError))
            .as("precondition: a real request timeout message")
            .anyMatch(m -> m.contains(queryValue));

        final JWKSUrlJWKSourceResolver<SecurityContext> resolver = new JWKSUrlJWKSourceResolver<>(
            jwksUrl,
            contentRetriever,
            Duration.ofMinutes(5)
        );
        final Throwable thrown = catchThrowable(() -> resolver.initialize().blockingAwait(10, TimeUnit.SECONDS));
        assertThat(thrown).isInstanceOf(ResolutionException.class);
        final ResolutionException error = (ResolutionException) thrown;
        final ResolutionException remembered = JWKSUrlJWKSourceResolver.failures.values().iterator().next().error();

        assertThat(appender.list)
            .filteredOn(event -> event.getLevel() == Level.WARN)
            .hasSize(1);
        assertThat(appender.list).allSatisfy(event -> assertThat(logged(event)).doesNotContain(queryValue));
        assertThat(messagesOf(error)).allSatisfy(message -> assertThat(message).doesNotContain(queryValue));
        assertThat(messagesOf(error.failure().cause())).allSatisfy(message -> assertThat(message).doesNotContain(queryValue));
        assertThat(messagesOf(remembered.failure().cause())).allSatisfy(message -> assertThat(message).doesNotContain(queryValue));
        assertThat(error.failure().cause().getMessage()).startsWith(
            "Failed to retrieve JWKS from url " + wmRuntimeInfo.getHttpBaseUrl() + JWKS_PATH + " - "
        );
    }

    private static String logged(ILoggingEvent event) {
        final StringBuilder logged = new StringBuilder(event.getFormattedMessage());
        for (IThrowableProxy proxy = event.getThrowableProxy(); proxy != null; proxy = proxy.getCause()) {
            logged.append('\n').append(proxy.getClassName()).append(": ").append(proxy.getMessage());
            for (IThrowableProxy suppressed : proxy.getSuppressed()) {
                logged.append('\n').append(suppressed.getMessage());
            }
        }
        return logged.toString();
    }

    private static List<String> messagesOf(Throwable throwable) {
        final List<String> messages = new ArrayList<>();
        for (Throwable current = throwable; current != null; current = current.getCause()) {
            messages.add(String.valueOf(current.getMessage()));
            for (Throwable suppressed : current.getSuppressed()) {
                messages.add(String.valueOf(suppressed.getMessage()));
            }
        }
        return messages;
    }
}
