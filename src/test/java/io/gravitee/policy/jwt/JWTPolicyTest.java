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
package io.gravitee.policy.jwt;

import static io.gravitee.gateway.api.ExecutionContext.ATTR_API;
import static io.gravitee.gateway.api.ExecutionContext.ATTR_USER;
import static io.gravitee.policy.jwt.JWTPolicy.CONTEXT_ATTRIBUTE_AUTHORIZED_PARTY;
import static io.gravitee.policy.jwt.JWTPolicy.CONTEXT_ATTRIBUTE_CLIENT_ID;
import static io.gravitee.policy.jwt.JWTPolicy.CONTEXT_ATTRIBUTE_JWT;
import static io.gravitee.policy.jwt.JWTPolicy.CONTEXT_ATTRIBUTE_JWT_CLAIMS;
import static io.gravitee.policy.jwt.JWTPolicy.CONTEXT_ATTRIBUTE_OAUTH_CLIENT_ID;
import static io.gravitee.policy.jwt.JWTPolicy.CONTEXT_ATTRIBUTE_TOKEN;
import static io.gravitee.policy.jwt.JWTPolicy.JWT_INSUFFICIENT_SCOPE;
import static io.gravitee.policy.jwt.JWTPolicy.JWT_INVALID_AUDIENCE;
import static io.gravitee.policy.jwt.JWTPolicy.JWT_INVALID_CERTIFICATE_BOUND_THUMBPRINT;
import static io.gravitee.policy.jwt.JWTPolicy.JWT_INVALID_TOKEN_KEY;
import static io.gravitee.policy.jwt.JWTPolicy.JWT_MISSING_TOKEN_KEY;
import static io.gravitee.policy.jwt.JWTPolicy.JWT_REVOKED;
import static io.gravitee.policy.jwt.JWTPolicy.JWT_UNTRUSTED_ISSUER;
import static io.gravitee.policy.jwt.JWTPolicy.UNAUTHORIZED_MESSAGE;
import static io.gravitee.reporter.api.http.SecurityType.JWT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.anyString;
import static org.mockito.Mockito.argThat;
import static org.mockito.Mockito.eq;
import static org.mockito.Mockito.isNull;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimNames;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.proc.JWTProcessor;
import io.gravitee.common.http.HttpStatusCode;
import io.gravitee.common.security.jwt.LazyJWT;
import io.gravitee.definition.model.v4.ApiType;
import io.gravitee.el.TemplateEngine;
import io.gravitee.el.spel.context.SecuredResolver;
import io.gravitee.gateway.api.buffer.Buffer;
import io.gravitee.gateway.api.http.HttpHeaderNames;
import io.gravitee.gateway.api.http.HttpHeaders;
import io.gravitee.gateway.reactive.api.context.ContextAttributes;
import io.gravitee.gateway.reactive.api.context.InternalContextAttributes;
import io.gravitee.gateway.reactive.api.context.http.HttpPlainExecutionContext;
import io.gravitee.gateway.reactive.api.context.http.HttpPlainRequest;
import io.gravitee.gateway.reactive.api.context.http.HttpPlainResponse;
import io.gravitee.gateway.reactive.api.context.kafka.KafkaConnectionContext;
import io.gravitee.gateway.reactive.api.el.EvaluableRequest;
import io.gravitee.gateway.reactive.api.policy.SecurityToken;
import io.gravitee.policy.jwt.configuration.JWTPolicyConfiguration;
import io.gravitee.policy.jwt.configuration.RevocationCheckConfiguration;
import io.gravitee.policy.jwt.jwk.provider.DefaultJWTProcessorProvider;
import io.gravitee.policy.jwt.revocation.RevocationChecker;
import io.gravitee.reporter.api.v4.metric.Metrics;
import io.reactivex.rxjava3.core.Completable;
import io.reactivex.rxjava3.core.Maybe;
import io.reactivex.rxjava3.observers.TestObserver;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.security.auth.callback.Callback;
import net.minidev.json.JSONObject;
import org.apache.kafka.common.security.oauthbearer.OAuthBearerValidatorCallback;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.core.env.Environment;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * @author Jeoffrey HAEYAERT (jeoffrey.haeyaert at graviteesource.com)
 * @author GraviteeSource Team
 */
@ExtendWith(MockitoExtension.class)
class JWTPolicyTest {

    private static final String TOKEN =
        "eyJraWQiOiJkZWZhdWx0IiwidHlwIjoiSldUIiwiYWxnIjoiSFMyNTYifQ.eyJzdWIiOiJ1bml0LXRlc3QiLCJhdWQiOiJ1bml0LXRlc3QiLCJpc3MiOiJodHRwczovL2dyYXZpdGVlLmlvIiwiZXhwIjoyMDU0MjU5MTMzLCJpYXQiOjE2NTQyNDQ3MzN9.Id0kPGSeJ9YKLJzR1Rm2V22MpRyQTnVUEXedyN8N0tk";
    private static final String TOKEN_WITHOUT_CLIENT_ID =
        "eyJraWQiOiJkZWZhdWx0IiwidHlwIjoiSldUIiwiYWxnIjoiSFMyNTYifQ.eyJpc3MiOiJodHRwczovL2dyYXZpdGVlLmlvIiwiZXhwIjoyMDU0MjU5MTMzLCJpYXQiOjE2NTQyNDQ3MzN9.N0RbUB1UYLWOz2aRacZ-nP6mPAi7UJrM13COMmHczgs";
    private static final String STANDARD_SUBJECT = "StandardSubject";
    private static final String AZP_CLIENT_ID = "azpClientId";
    private static final String CUSTOM_CLAIM_CLIENT_ID = "ClientIdClaim";
    private static final String CUSTOM_CLAIM_CLIENT_ID_VALUE = "CustomClaimClientIdValue";
    private static final String AUDIENCE_CLIENT_ID = "AudienceClientId";
    private static final String CLIENT_ID = "clientId";
    private static final String ISSUER = "https://gravitee.io";
    private static final String MOCK_EXCEPTION = "Mock exception";
    private static final String MOCK_JOSE_EXCEPTION = "Mock JOSE exception";
    private static final String CUSTOM_CLAIM_USER = "UserClaim";
    private static final String CUSTOM_CLAIM_USER_VALUE = "CustomClaimUser";

    @Mock
    private JWTPolicyConfiguration configuration;

    @Mock
    private DefaultJWTProcessorProvider jwtProcessorResolver;

    @Mock
    private JWTProcessor<SecurityContext> jwtProcessor;

    @Mock
    private HttpPlainExecutionContext ctx;

    @Mock
    private HttpPlainRequest request;

    @Mock
    private HttpPlainResponse response;

    @Mock
    private RevocationChecker revocationChecker;

    private JWTPolicy cut;

    /**
     * The gateway loads the EL method whitelist at startup; without it, no method can be called from an expression.
     */
    @BeforeAll
    static void initializeExpressionLanguage() {
        SecuredResolver.initialize(null);
    }

    @BeforeEach
    void init() {
        org.mockito.Mockito.lenient()
            .when(ctx.withLogger(org.mockito.ArgumentMatchers.any()))
            .thenReturn(org.slf4j.LoggerFactory.getLogger(getClass()));
        cut = new JWTPolicy(configuration);
        prepareClaimsSetCacheMocking();
        ReflectionTestUtils.setField(cut, "jwtProcessorResolver", jwtProcessorResolver);
        ReflectionTestUtils.setField(cut, "revocationChecker", revocationChecker);
    }

    private void prepareClaimsSetCacheMocking() {
        lenient().when(ctx.getAttribute(ATTR_API)).thenReturn("API_ID");
        lenient().when(ctx.getAttribute(CONTEXT_ATTRIBUTE_JWT)).thenReturn(null);
    }

    private static JWTPolicyConfiguration.ProtectedResourceMetadataConfiguration metadataConfiguration(String... authorizationServers) {
        JWTPolicyConfiguration.ProtectedResourceMetadataConfiguration metadata =
            new JWTPolicyConfiguration.ProtectedResourceMetadataConfiguration();
        // Arrays.asList, not List.of: the configuration comes from JSON and can carry null entries.
        metadata.setAuthorizationServers(Arrays.asList(authorizationServers));
        return metadata;
    }

    private void stubRequestPath(String path) {
        when(ctx.request()).thenReturn(request);
        when(request.path()).thenReturn(path);
    }

    private void stubWellKnownRequest(String path, String originalUrl) {
        stubRequestPath(path);
        when(ctx.getAttribute(ContextAttributes.ATTR_REQUEST_ORIGINAL_URL)).thenReturn(originalUrl);
    }

    private JsonNode serveWellKnownDocument() throws Exception {
        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        cut.onWellKnown(ctx).test().assertValue(true);

        verify(headers).set(HttpHeaderNames.CONTENT_TYPE, "application/json");

        final ArgumentCaptor<Buffer> bodyCaptor = ArgumentCaptor.forClass(Buffer.class);
        verify(response).body(bodyCaptor.capture());
        return new ObjectMapper().readTree(bodyCaptor.getValue().toString());
    }

    private static Stream<Arguments> provideClientIdParameters() {
        return Stream.of(
            Arguments.of(CONTEXT_ATTRIBUTE_AUTHORIZED_PARTY, AZP_CLIENT_ID, STANDARD_SUBJECT),
            Arguments.of(CONTEXT_ATTRIBUTE_AUTHORIZED_PARTY, AZP_CLIENT_ID, CUSTOM_CLAIM_USER_VALUE),
            Arguments.of(CUSTOM_CLAIM_CLIENT_ID, CUSTOM_CLAIM_CLIENT_ID_VALUE, STANDARD_SUBJECT),
            Arguments.of(JWTClaimNames.AUDIENCE, AUDIENCE_CLIENT_ID, STANDARD_SUBJECT),
            Arguments.of(CONTEXT_ATTRIBUTE_CLIENT_ID, CLIENT_ID, STANDARD_SUBJECT)
        );
    }

    @ParameterizedTest
    @MethodSource("provideClientIdParameters")
    void should_verify_token_with_client_id(String clientIdField, String expectedClientId, String expectedSubject)
        throws BadJOSEException, JOSEException {
        final Metrics metrics = mock(Metrics.class);
        final HttpHeaders headers = mock(HttpHeaders.class);
        final JWTClaimsSet.Builder claimsSetBuilder = new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .claim(clientIdField, expectedClientId)
            .expirationTime(new Date(System.currentTimeMillis() + 3600000));

        if (STANDARD_SUBJECT.equals(expectedSubject)) {
            claimsSetBuilder.subject(expectedSubject);
        } else {
            when(configuration.getUserClaim()).thenReturn(CUSTOM_CLAIM_USER);
            claimsSetBuilder.claim(CUSTOM_CLAIM_USER, expectedSubject);
        }

        if (CUSTOM_CLAIM_CLIENT_ID_VALUE.equals(expectedClientId)) {
            when(configuration.getClientIdClaim()).thenReturn(CUSTOM_CLAIM_CLIENT_ID);
        }

        final JWTClaimsSet claimsSet = claimsSetBuilder.build();

        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN));
        when(jwtProcessorResolver.provide(ctx)).thenReturn(Maybe.just(jwtProcessor));
        when(jwtProcessor.process(any(JWT.class), isNull())).thenReturn(claimsSet);
        when(ctx.request()).thenReturn(request);
        when(ctx.metrics()).thenReturn(metrics);
        when(ctx.getAttribute(CONTEXT_ATTRIBUTE_OAUTH_CLIENT_ID)).thenReturn(expectedClientId);
        when(ctx.getAttribute(ATTR_USER)).thenReturn(expectedSubject);
        when(request.headers()).thenReturn(headers);

        final TestObserver<Void> obs = cut.onRequest(ctx).test();

        obs.assertComplete();

        verifyMetricsAttributesAndHeaders(metrics, headers, expectedClientId, expectedSubject);
    }

    @Test
    void should_verify_token_from_request() throws BadJOSEException, JOSEException {
        final Metrics metrics = mock(Metrics.class);
        final HttpHeaders headers = mock(HttpHeaders.class);
        final JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject(STANDARD_SUBJECT)
            .claim(CONTEXT_ATTRIBUTE_CLIENT_ID, CLIENT_ID)
            .expirationTime(new Date(System.currentTimeMillis() + 3600000))
            .build();

        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN));
        when(jwtProcessorResolver.provide(ctx)).thenReturn(Maybe.just(jwtProcessor));
        when(jwtProcessor.process(any(JWT.class), isNull())).thenReturn(claimsSet);
        when(ctx.request()).thenReturn(request);
        when(ctx.metrics()).thenReturn(metrics);
        when(ctx.getAttribute(CONTEXT_ATTRIBUTE_OAUTH_CLIENT_ID)).thenReturn(CLIENT_ID);
        when(ctx.getAttribute(ATTR_USER)).thenReturn(STANDARD_SUBJECT);
        when(request.headers()).thenReturn(headers);

        final TestObserver<Void> obs = cut.onRequest(ctx).test();
        obs.assertComplete();

        verifyMetricsAttributesAndHeaders(metrics, headers, CLIENT_ID, STANDARD_SUBJECT);
    }

    @Test
    void should_apply_the_cache_per_processor() throws BadJOSEException, JOSEException {
        final JWTProcessor<SecurityContext> secondJwtProcessor = mock(JWTProcessor.class);
        stubTwoRequestsWithTheSameToken(jwtProcessor, secondJwtProcessor);
        when(secondJwtProcessor.process(any(JWT.class), isNull())).thenThrow(new BadJOSEException(MOCK_JOSE_EXCEPTION));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertComplete();
        cut.onRequest(ctx).test().assertError(Throwable.class);

        verify(secondJwtProcessor).process(any(JWT.class), isNull());
        verify(ctx).interruptWith(
            argThat(failure -> HttpStatusCode.UNAUTHORIZED_401 == failure.statusCode() && JWT_INVALID_TOKEN_KEY.equals(failure.key()))
        );
    }

    @Test
    void should_serve_a_known_token_from_the_cache() throws BadJOSEException, JOSEException {
        stubTwoRequestsWithTheSameToken(jwtProcessor, jwtProcessor);

        cut.onRequest(ctx).test().assertComplete();
        cut.onRequest(ctx).test().assertComplete();

        verify(jwtProcessor, times(1)).process(any(JWT.class), isNull());
    }

    @Test
    void should_verify_a_token_again_after_it_was_refused_for_its_certificate_thumbprint() throws BadJOSEException, JOSEException {
        stubTwoRequestsWithTheSameToken(jwtProcessor, jwtProcessor);
        JWTPolicyConfiguration.ConfirmationMethodValidation confirmationMethod = new JWTPolicyConfiguration.ConfirmationMethodValidation();
        confirmationMethod.getCertificateBoundThumbprint().setEnabled(true);
        when(configuration.getConfirmationMethodValidation()).thenReturn(confirmationMethod);
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);
        cut.onRequest(ctx).test().assertError(Throwable.class);

        verify(ctx, times(2)).interruptWith(argThat(failure -> JWT_INVALID_CERTIFICATE_BOUND_THUMBPRINT.equals(failure.key())));
        verify(jwtProcessor, times(2)).process(any(JWT.class), isNull());
    }

    private void stubTwoRequestsWithTheSameToken(JWTProcessor<SecurityContext> first, JWTProcessor<SecurityContext> second)
        throws BadJOSEException, JOSEException {
        final HttpHeaders headers = mock(HttpHeaders.class);
        final JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject(STANDARD_SUBJECT)
            .claim(CONTEXT_ATTRIBUTE_CLIENT_ID, CLIENT_ID)
            .expirationTime(new Date(System.currentTimeMillis() + 3600000))
            .build();
        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN));
        when(request.headers()).thenReturn(headers);
        when(ctx.request()).thenReturn(request);
        final Metrics metrics = mock(Metrics.class);
        lenient().when(ctx.metrics()).thenReturn(metrics);
        lenient().when(ctx.getAttribute(CONTEXT_ATTRIBUTE_OAUTH_CLIENT_ID)).thenReturn(CLIENT_ID);
        lenient().when(ctx.getAttribute(ATTR_USER)).thenReturn(STANDARD_SUBJECT);
        when(jwtProcessorResolver.provide(ctx)).thenReturn(Maybe.just(first), Maybe.just(second));
        when(first.process(any(JWT.class), isNull())).thenReturn(claimsSet);
    }

    @Test
    void should_verify_token_and_extract_claims_when_extract_claims_is_configured() throws BadJOSEException, JOSEException {
        final Metrics metrics = mock(Metrics.class);
        final HttpHeaders headers = mock(HttpHeaders.class);
        final JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject(STANDARD_SUBJECT)
            .claim(CONTEXT_ATTRIBUTE_CLIENT_ID, CLIENT_ID)
            .jwtID("jwtId")
            .expirationTime(new Date(System.currentTimeMillis() + 3600000))
            .build();

        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN));
        when(jwtProcessorResolver.provide(ctx)).thenReturn(Maybe.just(jwtProcessor));
        when(jwtProcessor.process(any(JWT.class), isNull())).thenReturn(claimsSet);
        when(ctx.request()).thenReturn(request);
        when(ctx.metrics()).thenReturn(metrics);
        when(request.headers()).thenReturn(headers);
        when(configuration.isExtractClaims()).thenReturn(true);
        when(ctx.getAttribute(CONTEXT_ATTRIBUTE_OAUTH_CLIENT_ID)).thenReturn(CLIENT_ID);
        when(ctx.getAttribute(ATTR_USER)).thenReturn(STANDARD_SUBJECT);

        final TestObserver<Void> obs = cut.onRequest(ctx).test();
        obs.assertComplete();

        verifyMetricsAttributesAndHeaders(metrics, headers, CLIENT_ID, STANDARD_SUBJECT);
        verify(ctx).setAttribute(CONTEXT_ATTRIBUTE_JWT_CLAIMS, claimsSet.getClaims());
    }

    @Test
    void should_verify_token_and_check_revocation_when_revocation_check_is_configured() throws BadJOSEException, JOSEException {
        final Metrics metrics = mock(Metrics.class);
        final HttpHeaders headers = mock(HttpHeaders.class);
        final JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject(STANDARD_SUBJECT)
            .claim(CONTEXT_ATTRIBUTE_CLIENT_ID, CLIENT_ID)
            .jwtID("testJti") // Adding jwtID for revocation check
            .expirationTime(new Date(System.currentTimeMillis() + 3600000))
            .build();

        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN));
        when(jwtProcessorResolver.provide(ctx)).thenReturn(Maybe.just(jwtProcessor));
        when(jwtProcessor.process(any(JWT.class), isNull())).thenReturn(claimsSet);
        when(ctx.request()).thenReturn(request);
        when(ctx.metrics()).thenReturn(metrics);
        when(request.headers()).thenReturn(headers);
        when(configuration.isExtractClaims()).thenReturn(true);
        when(ctx.getAttribute(CONTEXT_ATTRIBUTE_OAUTH_CLIENT_ID)).thenReturn(CLIENT_ID);
        when(ctx.getAttribute(ATTR_USER)).thenReturn(STANDARD_SUBJECT);

        // Configure revocation check
        RevocationCheckConfiguration revocationCheckConfiguration = mock(RevocationCheckConfiguration.class);
        when(configuration.getRevocationCheck()).thenReturn(revocationCheckConfiguration);
        when(revocationCheckConfiguration.isEnabled()).thenReturn(true);
        when(revocationChecker.isRevoked(claimsSet)).thenReturn(false);

        final TestObserver<Void> obs = cut.onRequest(ctx).test();
        obs.assertComplete();

        verify(revocationChecker).isRevoked(claimsSet);
        verifyMetricsAttributesAndHeaders(metrics, headers, CLIENT_ID, STANDARD_SUBJECT);
        verify(ctx).setAttribute(CONTEXT_ATTRIBUTE_JWT_CLAIMS, claimsSet.getClaims());
    }

    @Test
    void should_error_with_401_if_revocation_claim_is_revoked_and_revocation_check_is_configured() throws BadJOSEException, JOSEException {
        final HttpHeaders headers = mock(HttpHeaders.class);
        final JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject(STANDARD_SUBJECT)
            .claim(CONTEXT_ATTRIBUTE_CLIENT_ID, CLIENT_ID)
            .jwtID("revokedJti") // Adding revoked jwtID
            .expirationTime(new Date(System.currentTimeMillis() + 3600000))
            .build();

        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN));
        when(jwtProcessorResolver.provide(ctx)).thenReturn(Maybe.just(jwtProcessor));
        when(jwtProcessor.process(any(JWT.class), isNull())).thenReturn(claimsSet);
        when(ctx.request()).thenReturn(request);
        when(request.headers()).thenReturn(headers);

        // Configure revocation check to fail
        RevocationCheckConfiguration revocationCheckConfiguration = mock(RevocationCheckConfiguration.class);
        when(configuration.getRevocationCheck()).thenReturn(revocationCheckConfiguration);
        when(revocationCheckConfiguration.isEnabled()).thenReturn(true);
        when(revocationChecker.isRevoked(claimsSet)).thenReturn(true);
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        final TestObserver<Void> obs = cut.onRequest(ctx).test();
        obs.assertError(Throwable.class);

        verify(revocationChecker).isRevoked(claimsSet);
        verify(ctx).interruptWith(
            argThat(failure -> {
                assertEquals(HttpStatusCode.UNAUTHORIZED_401, failure.statusCode());
                assertEquals(UNAUTHORIZED_MESSAGE, failure.message());
                assertEquals(JWT_REVOKED, failure.key());
                assertNull(failure.parameters());
                assertNull(failure.contentType());
                return true;
            })
        );
    }

    @Test
    void should_error_with_401_missing_token_interruption_when_no_authorization_header() {
        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.request()).thenReturn(request);
        when(request.headers()).thenReturn(headers);
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        final TestObserver<Void> obs = cut.onRequest(ctx).test();
        obs.assertError(Throwable.class);

        verify(ctx).interruptWith(
            argThat(failure -> {
                assertEquals(HttpStatusCode.UNAUTHORIZED_401, failure.statusCode());
                assertEquals(UNAUTHORIZED_MESSAGE, failure.message());
                assertEquals(JWT_MISSING_TOKEN_KEY, failure.key());
                assertNull(failure.parameters());
                assertNull(failure.contentType());

                return true;
            })
        );
    }

    @Test
    void should_error_with_401_missing_token_interruption_when_no_token() {
        final HttpHeaders headers = mock(HttpHeaders.class);

        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(Collections.emptyList());
        when(ctx.request()).thenReturn(request);
        when(request.headers()).thenReturn(headers);
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        final TestObserver<Void> obs = cut.onRequest(ctx).test();
        obs.assertError(Throwable.class);

        verify(ctx).interruptWith(
            argThat(failure -> {
                assertEquals(HttpStatusCode.UNAUTHORIZED_401, failure.statusCode());
                assertEquals(UNAUTHORIZED_MESSAGE, failure.message());
                assertEquals(JWT_MISSING_TOKEN_KEY, failure.key());
                assertNull(failure.parameters());
                assertNull(failure.contentType());

                return true;
            })
        );
    }

    @Test
    void should_error_with_401_invalid_token_interruption_when_token_empty() {
        final HttpHeaders headers = mock(HttpHeaders.class);

        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer "));
        when(ctx.request()).thenReturn(request);
        when(request.headers()).thenReturn(headers);
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        final TestObserver<Void> obs = cut.onRequest(ctx).test();
        obs.assertError(Throwable.class);

        verify(ctx).interruptWith(
            argThat(failure -> {
                assertEquals(HttpStatusCode.UNAUTHORIZED_401, failure.statusCode());
                assertEquals(UNAUTHORIZED_MESSAGE, failure.message());
                assertEquals(JWT_INVALID_TOKEN_KEY, failure.key());
                assertNull(failure.parameters());
                assertNull(failure.contentType());

                return true;
            })
        );
    }

    @Test
    void should_error_with_401_invalid_token_interruption_when_token_rejected() throws BadJOSEException, JOSEException {
        stubResolvedSubscription();
        final Metrics metrics = stubRejectedToken(new JOSEException(MOCK_JOSE_EXCEPTION));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verify(ctx).interruptWith(
            argThat(failure -> {
                assertEquals(HttpStatusCode.UNAUTHORIZED_401, failure.statusCode());
                assertEquals(UNAUTHORIZED_MESSAGE, failure.message());
                assertEquals(JWT_INVALID_TOKEN_KEY, failure.key());
                assertNull(failure.parameters());
                assertNull(failure.contentType());

                return true;
            })
        );

        verify(metrics).setErrorMessage(MOCK_JOSE_EXCEPTION);
        verify(metrics, never()).setApplicationId(any());
        verify(metrics, never()).setPlanId(any());
        verify(metrics, never()).setSubscriptionId(any());
    }

    @Test
    void should_record_resolved_subscription_when_token_is_expired() throws BadJOSEException, JOSEException {
        stubResolvedSubscription();
        final Metrics metrics = stubRejectedToken(new BadJWTException("Expired JWT"));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verify(metrics).setApplicationId("application-id");
        verify(metrics).setPlanId("plan-id");
        verify(metrics).setSubscriptionId("subscription-id");
        verify(ctx).interruptWith(
            argThat(failure -> {
                assertEquals(HttpStatusCode.UNAUTHORIZED_401, failure.statusCode());
                assertEquals(UNAUTHORIZED_MESSAGE, failure.message());
                assertEquals(JWT_INVALID_TOKEN_KEY, failure.key());
                return true;
            })
        );
    }

    @Test
    void should_record_resolved_subscription_when_expiry_is_wrapped() throws BadJOSEException, JOSEException {
        stubResolvedSubscription();
        final Metrics metrics = stubRejectedToken(new JOSEException(MOCK_JOSE_EXCEPTION, new BadJWTException("Expired JWT")));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verify(metrics).setApplicationId("application-id");
        verify(metrics).setPlanId("plan-id");
        verify(metrics).setSubscriptionId("subscription-id");
    }

    @Test
    void should_leave_subscription_unset_when_expired_token_has_no_resolved_application() throws BadJOSEException, JOSEException {
        final Metrics metrics = stubRejectedToken(new BadJWTException("Expired JWT"));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verify(metrics, never()).setApplicationId(any());
        verify(metrics, never()).setPlanId(any());
        verify(metrics, never()).setSubscriptionId(any());
        verify(ctx).interruptWith(argThat(failure -> JWT_INVALID_TOKEN_KEY.equals(failure.key())));
    }

    @Test
    void should_leave_subscription_unset_when_token_is_rejected_for_another_claim() throws BadJOSEException, JOSEException {
        stubResolvedSubscription();
        final Metrics metrics = stubRejectedToken(new BadJWTException("JWT before use time"));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verify(metrics, never()).setApplicationId(any());
        verify(metrics, never()).setPlanId(any());
        verify(metrics, never()).setSubscriptionId(any());
    }

    private void stubResolvedSubscription() {
        lenient().when(ctx.getAttribute(ContextAttributes.ATTR_APPLICATION)).thenReturn("application-id");
        lenient().when(ctx.getAttribute(ContextAttributes.ATTR_PLAN)).thenReturn("plan-id");
        lenient().when(ctx.getAttribute(ContextAttributes.ATTR_SUBSCRIPTION_ID)).thenReturn("subscription-id");
    }

    private Metrics stubRejectedToken(Throwable thrown) throws BadJOSEException, JOSEException {
        final Metrics metrics = mock(Metrics.class);
        final HttpHeaders headers = mock(HttpHeaders.class);
        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN));
        when(request.headers()).thenReturn(headers);
        when(jwtProcessorResolver.provide(ctx)).thenReturn(Maybe.just(jwtProcessor));
        when(jwtProcessor.process(Mockito.<JWT>argThat(jwt -> TOKEN.equals(jwt.getParsedString())), isNull())).thenThrow(thrown);
        when(ctx.request()).thenReturn(request);
        when(ctx.metrics()).thenReturn(metrics);
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));
        return metrics;
    }

    @Test
    void should_return_order_0() {
        assertEquals(0, cut.order());
    }

    @Test
    void should_return_jwt_policy_id() {
        assertEquals("jwt", cut.id());
    }

    @Test
    void should_validate_subscription() {
        assertTrue(cut.requireSubscription());
    }

    @Test
    void should_not_require_subscription_for_mcp_proxy_api_advertising_metadata() {
        when(ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_API_TYPE)).thenReturn("MCP_PROXY");
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));

        assertThat(cut.requireSubscription(ctx)).isFalse();
    }

    @Test
    void should_require_subscription_for_mcp_proxy_api_without_metadata() {
        when(ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_API_TYPE)).thenReturn("MCP_PROXY");

        assertThat(cut.requireSubscription(ctx)).isTrue();
    }

    @Test
    void should_require_subscription_for_non_mcp_proxy_api() {
        when(ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_API_TYPE)).thenReturn("PROXY");

        assertThat(cut.requireSubscription(ctx)).isTrue();
    }

    @Test
    void should_require_subscription_when_api_type_is_absent() {
        when(ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_API_TYPE)).thenReturn(null);

        assertThat(cut.requireSubscription(ctx)).isTrue();
    }

    @Test
    void wwwAuthenticate_should_always_challenge_with_bearer_when_metadata_is_not_configured() {
        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        final TestObserver<Boolean> obs = cut.wwwAuthenticate(ctx).test();

        obs.assertValue(true);
        verify(headers).set(HttpHeaderNames.WWW_AUTHENTICATE, "Bearer");
    }

    @Test
    void wwwAuthenticate_should_advertise_the_inserted_metadata_url_for_an_mcp_proxy_api() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        when(ctx.getAttribute(ContextAttributes.ATTR_REQUEST_ORIGINAL_URL)).thenReturn("https://gateway.example.com/mcp");
        when(ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_API_TYPE)).thenReturn("MCP_PROXY");

        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        final TestObserver<Boolean> obs = cut.wwwAuthenticate(ctx).test();

        obs.assertValue(true);
        verify(headers).set(
            HttpHeaderNames.WWW_AUTHENTICATE,
            "Bearer resource_metadata=\"https://gateway.example.com/.well-known/oauth-protected-resource/mcp\""
        );
    }

    @Test
    void wwwAuthenticate_should_advertise_the_path_based_metadata_url_for_any_other_api() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        when(ctx.getAttribute(ContextAttributes.ATTR_REQUEST_ORIGINAL_URL)).thenReturn("https://gateway.example.com/prm-probe/mcp");
        when(ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_API_TYPE)).thenReturn("PROXY");

        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        cut.wwwAuthenticate(ctx).test().assertValue(true);

        verify(headers).set(
            HttpHeaderNames.WWW_AUTHENTICATE,
            "Bearer resource_metadata=\"https://gateway.example.com/prm-probe/mcp/.well-known/oauth-protected-resource\""
        );
    }

    @Test
    void wwwAuthenticate_should_keep_the_trailing_slash_so_the_resource_matches_the_requested_url() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        when(ctx.getAttribute(ContextAttributes.ATTR_REQUEST_ORIGINAL_URL)).thenReturn("https://gateway.example.com/prm-probe/");
        when(ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_API_TYPE)).thenReturn("PROXY");

        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        cut.wwwAuthenticate(ctx).test().assertValue(true);

        verify(headers).set(
            HttpHeaderNames.WWW_AUTHENTICATE,
            "Bearer resource_metadata=\"https://gateway.example.com/prm-probe//.well-known/oauth-protected-resource\""
        );
    }

    @Test
    void wwwAuthenticate_should_advertise_the_host_root_metadata_url_for_an_api_rooted_at_the_origin() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        when(ctx.getAttribute(ContextAttributes.ATTR_REQUEST_ORIGINAL_URL)).thenReturn("https://gateway.example.com/");
        when(ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_API_TYPE)).thenReturn("PROXY");

        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        cut.wwwAuthenticate(ctx).test().assertValue(true);

        verify(headers).set(
            HttpHeaderNames.WWW_AUTHENTICATE,
            "Bearer resource_metadata=\"https://gateway.example.com/.well-known/oauth-protected-resource\""
        );
    }

    @Test
    void wwwAuthenticate_should_fall_back_to_bearer_when_request_url_is_unavailable() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));

        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        final TestObserver<Boolean> obs = cut.wwwAuthenticate(ctx).test();

        obs.assertValue(true);
        verify(headers).set(HttpHeaderNames.WWW_AUTHENTICATE, "Bearer");
    }

    @Test
    void wwwAuthenticate_should_keep_the_hint_when_the_query_string_is_not_a_valid_uri() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        when(ctx.getAttribute(ContextAttributes.ATTR_REQUEST_ORIGINAL_URL)).thenReturn("https://gateway.example.com/mcp?a=b|c");

        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        cut.wwwAuthenticate(ctx).test().assertValue(true);

        verify(headers).set(
            HttpHeaderNames.WWW_AUTHENTICATE,
            "Bearer resource_metadata=\"https://gateway.example.com/mcp/.well-known/oauth-protected-resource\""
        );
    }

    @Test
    void wwwAuthenticate_should_fall_back_to_bearer_when_the_path_cannot_be_parsed() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        when(ctx.getAttribute(ContextAttributes.ATTR_REQUEST_ORIGINAL_URL)).thenReturn("https://gateway.example.com/mcp|x");

        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        cut.wwwAuthenticate(ctx).test().assertValue(true);

        verify(headers).set(HttpHeaderNames.WWW_AUTHENTICATE, "Bearer");
    }

    @Test
    void onWellKnown_should_return_false_when_metadata_is_not_configured() {
        final TestObserver<Boolean> obs = cut.onWellKnown(ctx).test();

        obs.assertValue(false);
        verify(ctx, Mockito.never()).response();
    }

    @Test
    void onWellKnown_should_return_false_when_authorization_servers_are_blank() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("   "));

        final TestObserver<Boolean> obs = cut.onWellKnown(ctx).test();

        obs.assertValue(false);
        verify(ctx, Mockito.never()).response();
    }

    @Test
    void onWellKnown_should_return_false_when_path_does_not_match_well_known_path() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        stubRequestPath("/mcp");

        final TestObserver<Boolean> obs = cut.onWellKnown(ctx).test();

        obs.assertValue(false);
        verify(ctx, Mockito.never()).response();
        verify(ctx, Mockito.never()).getAttribute(ContextAttributes.ATTR_REQUEST_ORIGINAL_URL);
    }

    @Test
    void onWellKnown_should_return_false_when_well_known_segment_is_neither_a_prefix_nor_a_suffix() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        stubWellKnownRequest(
            "/mcp/.well-known/oauth-protected-resource/extra",
            "https://gateway.example.com/mcp/.well-known/oauth-protected-resource/extra"
        );

        cut.onWellKnown(ctx).test().assertValue(false);

        verify(ctx, Mockito.never()).response();
    }

    @Test
    void onWellKnown_should_return_false_when_the_well_known_path_has_no_segment_boundary() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        stubWellKnownRequest(
            "/.well-known/oauth-protected-resourceXYZ",
            "https://gateway.example.com/.well-known/oauth-protected-resourceXYZ"
        );

        cut.onWellKnown(ctx).test().assertValue(false);

        verify(ctx, Mockito.never()).response();
    }

    @Test
    void onWellKnown_should_serve_the_document_when_the_query_string_is_not_a_valid_uri() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        stubWellKnownRequest(
            "/.well-known/oauth-protected-resource/mcp",
            "https://gateway.example.com/.well-known/oauth-protected-resource/mcp?q={\"a\":1}"
        );

        assertThat(serveWellKnownDocument().get("resource").asText()).isEqualTo("https://gateway.example.com/mcp");
    }

    @Test
    void onWellKnown_should_return_false_when_the_path_cannot_be_parsed() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        stubWellKnownRequest(
            "/.well-known/oauth-protected-resource/mcp|x",
            "https://gateway.example.com/.well-known/oauth-protected-resource/mcp|x"
        );

        cut.onWellKnown(ctx).test().assertValue(false);

        verify(ctx, Mockito.never()).response();
    }

    @Test
    void onWellKnown_should_return_false_when_the_original_url_is_unavailable() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        stubRequestPath("/.well-known/oauth-protected-resource/mcp");

        cut.onWellKnown(ctx).test().assertValue(false);

        verify(ctx, Mockito.never()).response();
    }

    @Test
    void onWellKnown_should_serve_protected_resource_metadata_document() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(
            metadataConfiguration("https://my-tenant.logto.app/oidc", "https://backup.logto.app/oidc")
        );
        when(configuration.getRequiredScopes()).thenReturn(List.of("openid", "mcp:access"));
        stubWellKnownRequest(
            "/.well-known/oauth-protected-resource/mcp",
            "https://gateway.example.com/.well-known/oauth-protected-resource/mcp"
        );

        final JsonNode json = serveWellKnownDocument();

        assertThat(json.get("resource").asText()).isEqualTo("https://gateway.example.com/mcp");
        assertThat(toStringList(json.get("authorization_servers"))).containsExactly(
            "https://my-tenant.logto.app/oidc",
            "https://backup.logto.app/oidc"
        );
        assertThat(toStringList(json.get("scopes_supported"))).containsExactly("openid", "mcp:access");
    }

    @Test
    void onWellKnown_should_serve_the_document_on_the_path_based_form() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        stubWellKnownRequest(
            "/mcp/.well-known/oauth-protected-resource",
            "https://gateway.example.com/mcp/.well-known/oauth-protected-resource"
        );

        assertThat(serveWellKnownDocument().get("resource").asText()).isEqualTo("https://gateway.example.com/mcp");
    }

    @Test
    void onWellKnown_should_normalize_the_resource_of_an_api_rooted_at_the_origin() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        stubWellKnownRequest("/.well-known/oauth-protected-resource", "https://gateway.example.com/.well-known/oauth-protected-resource");

        assertThat(serveWellKnownDocument().get("resource").asText()).isEqualTo("https://gateway.example.com/");
    }

    @Test
    void onWellKnown_should_keep_the_trailing_slash_of_the_resource_on_the_path_based_form() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        stubWellKnownRequest(
            "/prm-probe//.well-known/oauth-protected-resource",
            "https://gateway.example.com/prm-probe//.well-known/oauth-protected-resource"
        );

        assertThat(serveWellKnownDocument().get("resource").asText()).isEqualTo("https://gateway.example.com/prm-probe/");
    }

    @Test
    void onWellKnown_should_not_advertise_blank_or_null_authorization_servers() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(
            metadataConfiguration("", null, "https://my-tenant.logto.app/oidc", "   ")
        );
        stubWellKnownRequest(
            "/.well-known/oauth-protected-resource/mcp",
            "https://gateway.example.com/.well-known/oauth-protected-resource/mcp"
        );

        assertThat(toStringList(serveWellKnownDocument().get("authorization_servers"))).containsExactly("https://my-tenant.logto.app/oidc");
    }

    /**
     * The document advertises the scopes a client should request whether or not the gateway enforces them:
     * a client that receives no `scopes_supported` requests no scope, and an authorization server asked for a
     * resource without any scope refuses to issue a token at all.
     */
    @Test
    void onWellKnown_should_advertise_required_scopes_even_when_enforcement_is_disabled() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        when(configuration.getRequiredScopes()).thenReturn(List.of("openid", "mcp:access"));
        stubWellKnownRequest(
            "/.well-known/oauth-protected-resource/mcp",
            "https://gateway.example.com/.well-known/oauth-protected-resource/mcp"
        );

        assertThat(configuration.isCheckRequiredScopes()).isFalse();
        assertThat(toStringList(serveWellKnownDocument().get("scopes_supported"))).containsExactly("openid", "mcp:access");
    }

    @Test
    void onWellKnown_should_omit_scopes_supported_when_no_required_scopes_are_configured() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        stubWellKnownRequest(
            "/.well-known/oauth-protected-resource/mcp",
            "https://gateway.example.com/.well-known/oauth-protected-resource/mcp"
        );

        assertThat(serveWellKnownDocument().has("scopes_supported")).isFalse();
    }

    @Test
    void should_not_fail_when_the_protected_resource_metadata_configuration_is_absent() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(null);

        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        cut.wwwAuthenticate(ctx).test().assertValue(true);
        cut.onWellKnown(ctx).test().assertValue(false);

        verify(headers).set(HttpHeaderNames.WWW_AUTHENTICATE, "Bearer");
    }

    @Test
    void should_interrupt_with_401_when_required_scope_is_missing() throws Exception {
        final JWTClaimsSet claimsSet = scopedClaimsSet("scope", "openid profile");

        when(configuration.isCheckRequiredScopes()).thenReturn(true);
        when(configuration.getRequiredScopes()).thenReturn(List.of("mcp:access"));
        when(configuration.isModeStrict()).thenReturn(true);

        stubTokenProcessing(claimsSet);
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verify(ctx).interruptWith(
            argThat(failure -> {
                assertEquals(HttpStatusCode.UNAUTHORIZED_401, failure.statusCode());
                assertEquals(JWT_INSUFFICIENT_SCOPE, failure.key());
                return true;
            })
        );
    }

    @Test
    void should_interrupt_with_401_when_token_carries_no_scope_claim() throws Exception {
        final JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject(STANDARD_SUBJECT)
            .expirationTime(new Date(System.currentTimeMillis() + 3600000))
            .build();

        when(configuration.isCheckRequiredScopes()).thenReturn(true);
        when(configuration.getRequiredScopes()).thenReturn(List.of("mcp:access"));

        stubTokenProcessing(claimsSet);
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verify(ctx).interruptWith(argThat(failure -> JWT_INSUFFICIENT_SCOPE.equals(failure.key())));
    }

    @Test
    void should_accept_token_carrying_every_required_scope_in_strict_mode() throws Exception {
        final JWTClaimsSet claimsSet = scopedClaimsSet("scope", "openid mcp:access");

        when(configuration.isCheckRequiredScopes()).thenReturn(true);
        when(configuration.getRequiredScopes()).thenReturn(List.of("openid", "mcp:access"));
        when(configuration.isModeStrict()).thenReturn(true);

        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();
    }

    @Test
    void should_accept_token_carrying_a_single_required_scope_in_lenient_mode() throws Exception {
        final JWTClaimsSet claimsSet = scopedClaimsSet("scope", "openid");

        when(configuration.isCheckRequiredScopes()).thenReturn(true);
        when(configuration.getRequiredScopes()).thenReturn(List.of("openid", "mcp:access"));
        when(configuration.isModeStrict()).thenReturn(false);

        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();
    }

    @Test
    void should_read_scopes_from_scp_array_claim() throws Exception {
        final JWTClaimsSet claimsSet = scopedClaimsSet("scp", List.of("openid", "mcp:access"));

        when(configuration.isCheckRequiredScopes()).thenReturn(true);
        when(configuration.getRequiredScopes()).thenReturn(List.of("mcp:access"));
        when(configuration.isModeStrict()).thenReturn(true);

        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();
    }

    @Test
    void should_interrupt_with_401_when_token_issuer_is_not_a_configured_authorization_server() throws Exception {
        final JWTClaimsSet claimsSet = claimsSet("https://another-issuer.example.com", null);

        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(ISSUER));

        givenAnMcpProxy();
        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_UNTRUSTED_ISSUER);
    }

    @Test
    void should_interrupt_with_401_when_token_carries_no_issuer_and_authorization_servers_are_configured() throws Exception {
        final JWTClaimsSet claimsSet = claimsSet(null, null);

        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(ISSUER));

        givenAnMcpProxy();
        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_UNTRUSTED_ISSUER);
    }

    @Test
    void should_accept_token_issued_by_one_of_the_configured_authorization_servers() throws Exception {
        final JWTClaimsSet claimsSet = claimsSet(ISSUER, List.of("api://mcp-server"));

        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://other.example/", ISSUER));
        when(configuration.getAudiences()).thenReturn(List.of("api://mcp-server"));

        givenAnMcpProxy();
        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();
    }

    @ParameterizedTest
    @NullAndEmptySource
    void should_interrupt_with_401_when_no_audience_is_configured_and_no_subscription_is_required(List<String> audiences) throws Exception {
        final JWTClaimsSet claimsSet = claimsSet(ISSUER, List.of("api://mcp-server"));

        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(ISSUER));
        when(configuration.getAudiences()).thenReturn(audiences);

        givenAnMcpProxy();
        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_INVALID_AUDIENCE);
    }

    @Test
    void should_accept_any_audience_when_none_is_configured_and_a_subscription_is_required() throws Exception {
        final JWTClaimsSet claimsSet = claimsSet(ISSUER, List.of("api://any-app"));

        lenient().when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(ISSUER));
        when(configuration.getAudiences()).thenReturn(List.of());

        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();
    }

    @ParameterizedTest
    @ValueSource(strings = { "https://issuer.example/\n", " https://issuer.example/ ", "https://issuer.example/\t" })
    void should_ignore_whitespace_around_a_configured_authorization_server(String configured) throws Exception {
        final JWTClaimsSet claimsSet = claimsSet("https://issuer.example/", List.of("api://mcp-server"));

        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(configured));
        when(configuration.getAudiences()).thenReturn(List.of("api://mcp-server"));

        givenAnMcpProxy();
        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();
    }

    @ParameterizedTest
    @ValueSource(strings = { "api://mcp-server\n", " api://mcp-server ", "api://mcp-server\r\n" })
    void should_ignore_whitespace_around_a_configured_audience(String configured) throws Exception {
        final JWTClaimsSet claimsSet = claimsSet(ISSUER, List.of("api://mcp-server"));

        when(configuration.getAudiences()).thenReturn(List.of(configured));

        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();
    }

    @Test
    void should_interrupt_with_401_when_configured_audiences_are_blank_and_token_audience_is_empty() throws Exception {
        final JWTClaimsSet claimsSet = claimsSet(ISSUER, List.of(""));

        when(configuration.getAudiences()).thenReturn(Arrays.asList(" ", "\n", null));

        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_INVALID_AUDIENCE);
    }

    @Test
    void should_compare_issuer_exactly() throws Exception {
        final JWTClaimsSet claimsSet = claimsSet(ISSUER + "/", null);

        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(ISSUER));

        givenAnMcpProxy();
        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_UNTRUSTED_ISSUER);
    }

    @Test
    void should_accept_any_issuer_when_a_subscription_is_required() throws Exception {
        final JWTClaimsSet claimsSet = claimsSet("https://another-issuer.example.com", null);

        lenient().when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(ISSUER));

        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();
    }

    @Test
    void should_accept_any_issuer_when_no_authorization_server_is_configured() throws Exception {
        final JWTClaimsSet claimsSet = claimsSet("https://anywhere.example/", null);

        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("  "));

        givenAnMcpProxy();
        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();
    }

    @Test
    void should_interrupt_with_401_when_token_audience_is_not_configured() throws Exception {
        final JWTClaimsSet claimsSet = claimsSet(ISSUER, List.of("api://another-app"));

        when(configuration.getAudiences()).thenReturn(List.of("api://mcp-server"));

        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_INVALID_AUDIENCE);
    }

    @Test
    void should_interrupt_with_401_when_token_carries_no_audience_and_audiences_are_configured() throws Exception {
        final JWTClaimsSet claimsSet = claimsSet(ISSUER, null);

        when(configuration.getAudiences()).thenReturn(List.of("api://mcp-server"));

        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_INVALID_AUDIENCE);
    }

    @Test
    void should_accept_token_whose_audiences_contain_a_configured_one() throws Exception {
        final JWTClaimsSet claimsSet = claimsSet(ISSUER, List.of("api://another-app", "api://mcp-server"));

        when(configuration.getAudiences()).thenReturn(List.of("api://mcp-server"));

        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();
    }

    @Test
    void should_interrupt_with_401_when_configured_audiences_are_blank() throws Exception {
        final JWTClaimsSet claimsSet = claimsSet(ISSUER, List.of("api://another-app"));

        when(configuration.getAudiences()).thenReturn(Arrays.asList(" ", null));

        stubTokenProcessing(claimsSet);
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_INVALID_AUDIENCE);
    }

    @ParameterizedTest
    @CsvSource({ "api://mcp-server,", "api://another-app,invalid_token" })
    void should_apply_the_configured_audiences_to_a_kafka_connection(String tokenAudience, String expectedError) throws Exception {
        final KafkaConnectionContext kafkaContext = mock(KafkaConnectionContext.class);
        final OAuthBearerValidatorCallback callback = new OAuthBearerValidatorCallback(TOKEN);
        lenient().when(kafkaContext.callbacks()).thenReturn(new Callback[] { callback });
        lenient().when(kafkaContext.getComponent(Environment.class)).thenReturn(new StandardEnvironment());
        lenient().when(kafkaContext.getAttribute(CONTEXT_ATTRIBUTE_TOKEN)).thenReturn(TOKEN);
        when(configuration.getAudiences()).thenReturn(List.of("api://mcp-server"));
        when(jwtProcessorResolver.provide(kafkaContext)).thenReturn(Maybe.just(jwtProcessor));
        when(jwtProcessor.process(any(JWT.class), isNull())).thenReturn(claimsSet(ISSUER, List.of(tokenAudience)));

        cut.authenticate(kafkaContext).test().assertComplete();

        assertThat(callback.errorStatus()).isEqualTo(expectedError);
        assertThat(callback.token() == null).isEqualTo(expectedError != null);
    }

    private void givenAnMcpProxy() {
        when(ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_API_TYPE)).thenReturn(ApiType.MCP_PROXY.name());
    }

    private JWTClaimsSet claimsSet(String issuer, List<String> audiences) {
        return new JWTClaimsSet.Builder()
            .issuer(issuer)
            .audience(audiences)
            .subject(STANDARD_SUBJECT)
            .expirationTime(new Date(System.currentTimeMillis() + 3600000))
            .build();
    }

    private void verifyInterruptedWithKey(String key) {
        verify(ctx).interruptWith(
            argThat(failure -> {
                assertEquals(HttpStatusCode.UNAUTHORIZED_401, failure.statusCode());
                assertEquals(key, failure.key());
                return true;
            })
        );
    }

    private JWTClaimsSet scopedClaimsSet(String claimName, Object scopes) {
        return new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject(STANDARD_SUBJECT)
            .claim(claimName, scopes)
            .expirationTime(new Date(System.currentTimeMillis() + 3600000))
            .build();
    }

    private void stubTokenProcessing(JWTClaimsSet claimsSet) throws BadJOSEException, JOSEException {
        final HttpHeaders headers = mock(HttpHeaders.class);
        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN));
        when(jwtProcessorResolver.provide(ctx)).thenReturn(Maybe.just(jwtProcessor));
        when(jwtProcessor.process(any(JWT.class), isNull())).thenReturn(claimsSet);
        when(ctx.request()).thenReturn(request);
        when(request.headers()).thenReturn(headers);
    }

    @Test
    void extractSecurityToken_should_return_securityToken_when_token_is_present() {
        final HttpHeaders headers = mock(HttpHeaders.class);

        when(ctx.request()).thenReturn(request);
        when(request.headers()).thenReturn(headers);
        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN));

        final TestObserver<SecurityToken> obs = cut.extractSecurityToken(ctx).test();

        obs.assertValue(
            token -> token.getTokenType().equals(SecurityToken.TokenType.CLIENT_ID.name()) && token.getTokenValue().equals("unit-test")
        );
        verify(ctx).setAttribute(eq(CONTEXT_ATTRIBUTE_JWT), Mockito.<LazyJWT>argThat(jwt -> TOKEN.equals(jwt.getToken())));
    }

    @Test
    void extractSecurityToken_should_return_invalid_securityToken_when_token_contains_no_clientId() {
        final HttpHeaders headers = mock(HttpHeaders.class);

        when(ctx.request()).thenReturn(request);
        when(request.headers()).thenReturn(headers);
        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN_WITHOUT_CLIENT_ID));

        final TestObserver<SecurityToken> obs = cut.extractSecurityToken(ctx).test();

        obs
            .assertComplete()
            .assertValueCount(1)
            .assertValue(securityToken -> {
                assertThat(securityToken.getTokenType()).isEqualTo(SecurityToken.TokenType.CLIENT_ID.name());
                assertThat(securityToken.isInvalid()).isTrue();
                return true;
            });
    }

    @Test
    void extractSecurityToken_should_leave_a_plan_requiring_no_subscription_to_the_next_plan_when_the_issuer_is_not_listed() {
        givenAnMcpProxy();
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://another-issuer.example"));
        givenBearerToken(TOKEN);

        final TestObserver<SecurityToken> obs = cut.extractSecurityToken(ctx).test();

        obs.assertComplete().assertValue(SecurityToken::isInvalid);
    }

    @Test
    void extractSecurityToken_should_leave_a_plan_requiring_no_subscription_to_the_next_plan_when_the_token_has_no_issuer() {
        givenAnMcpProxy();
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(ISSUER));
        givenBearerToken(new PlainJWT(new JWTClaimsSet.Builder().subject("unit-test").audience("unit-test").build()).serialize());

        final TestObserver<SecurityToken> obs = cut.extractSecurityToken(ctx).test();

        obs.assertComplete().assertValue(SecurityToken::isInvalid);
    }

    @ParameterizedTest
    @ValueSource(strings = { ISSUER, " " + ISSUER + "\n" })
    void extractSecurityToken_should_select_a_plan_requiring_no_subscription_when_the_issuer_is_listed(String listedIssuer) {
        givenAnMcpProxy();
        when(configuration.getProtectedResourceMetadata()).thenReturn(
            metadataConfiguration("https://another-issuer.example", listedIssuer)
        );
        givenBearerToken(TOKEN);

        final TestObserver<SecurityToken> obs = cut.extractSecurityToken(ctx).test();

        obs.assertComplete().assertValue(token -> !token.isInvalid() && "unit-test".equals(token.getTokenValue()));
    }

    @Test
    void extractSecurityToken_should_not_check_the_issuer_on_a_plan_requiring_a_subscription() {
        when(ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_API_TYPE)).thenReturn(ApiType.PROXY.name());
        lenient().when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://another-issuer.example"));
        givenBearerToken(TOKEN);

        final TestObserver<SecurityToken> obs = cut.extractSecurityToken(ctx).test();

        obs.assertComplete().assertValue(token -> !token.isInvalid() && "unit-test".equals(token.getTokenValue()));
    }

    private void givenBearerToken(String token) {
        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.request()).thenReturn(request);
        when(request.headers()).thenReturn(headers);
        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + token));
    }

    @Test
    void extractSecurityToken_should_return_empty_when_token_is_absent() {
        final HttpHeaders headers = mock(HttpHeaders.class);

        when(ctx.request()).thenReturn(request);
        when(request.headers()).thenReturn(headers);

        final TestObserver<SecurityToken> obs = cut.extractSecurityToken(ctx).test();

        obs.assertComplete().assertValueCount(0);
    }

    @Test
    void should_resolve_nested_clientid_claim_in_v4_path() throws BadJOSEException, JOSEException {
        final Metrics metrics = mock(Metrics.class);
        final HttpHeaders headers = mock(HttpHeaders.class);

        // JWT payload: nested act and repository
        JSONObject act = new JSONObject();
        act.put("repository", "dktunited/poc-github-fedid-token-exchange");

        final JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject(STANDARD_SUBJECT)
            .claim("act", act)
            .expirationTime(new Date(System.currentTimeMillis() + 3600000))
            .build();

        when(configuration.getClientIdClaim()).thenReturn("act.repository");
        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN));
        when(jwtProcessorResolver.provide(ctx)).thenReturn(Maybe.just(jwtProcessor));
        when(jwtProcessor.process(any(JWT.class), isNull())).thenReturn(claimsSet);
        when(ctx.request()).thenReturn(request);
        when(ctx.metrics()).thenReturn(metrics);
        when(ctx.getAttribute(CONTEXT_ATTRIBUTE_OAUTH_CLIENT_ID)).thenReturn("dktunited/poc-github-fedid-token-exchange");
        when(ctx.getAttribute(ATTR_USER)).thenReturn(STANDARD_SUBJECT);
        when(request.headers()).thenReturn(headers);

        final TestObserver<Void> obs = cut.onRequest(ctx).test();
        obs.assertComplete();

        verify(ctx).setAttribute(CONTEXT_ATTRIBUTE_OAUTH_CLIENT_ID, "dktunited/poc-github-fedid-token-exchange");
    }

    @Test
    void should_resolve_nested_user_claim_in_v4_path() throws BadJOSEException, JOSEException {
        final Metrics metrics = mock(Metrics.class);
        final HttpHeaders headers = mock(HttpHeaders.class);

        // JWT payload: nested realm_access and preferred_username
        JSONObject realmAccess = new JSONObject();
        realmAccess.put("preferred_username", "john.doe");

        final JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject(STANDARD_SUBJECT)
            .claim(CLIENT_ID, CLIENT_ID)
            .claim("realm_access", realmAccess)
            .expirationTime(new Date(System.currentTimeMillis() + 3600000))
            .build();

        when(configuration.getUserClaim()).thenReturn("realm_access.preferred_username");
        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN));
        when(jwtProcessorResolver.provide(ctx)).thenReturn(Maybe.just(jwtProcessor));
        when(jwtProcessor.process(any(JWT.class), isNull())).thenReturn(claimsSet);
        when(ctx.request()).thenReturn(request);
        when(ctx.metrics()).thenReturn(metrics);
        when(ctx.getAttribute(CONTEXT_ATTRIBUTE_OAUTH_CLIENT_ID)).thenReturn(CLIENT_ID);
        when(ctx.getAttribute(ATTR_USER)).thenReturn("john.doe");
        when(request.headers()).thenReturn(headers);

        final TestObserver<Void> obs = cut.onRequest(ctx).test();
        obs.assertComplete();

        verify(ctx).setAttribute(ATTR_USER, "john.doe");
    }

    @Test
    void should_resolve_flat_user_claim_when_literal_dot_name_exists_in_v4_path() throws BadJOSEException, JOSEException {
        final Metrics metrics = mock(Metrics.class);
        final HttpHeaders headers = mock(HttpHeaders.class);

        // A top-level claim whose name literally contains a dot must win over nested resolution.
        final JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject(STANDARD_SUBJECT)
            .claim(CLIENT_ID, CLIENT_ID)
            .claim("x.y", "flat-user-value")
            .expirationTime(new Date(System.currentTimeMillis() + 3600000))
            .build();

        when(configuration.getUserClaim()).thenReturn("x.y");
        when(headers.getAll(HttpHeaderNames.AUTHORIZATION)).thenReturn(List.of("Bearer " + TOKEN));
        when(jwtProcessorResolver.provide(ctx)).thenReturn(Maybe.just(jwtProcessor));
        when(jwtProcessor.process(any(JWT.class), isNull())).thenReturn(claimsSet);
        when(ctx.request()).thenReturn(request);
        when(ctx.metrics()).thenReturn(metrics);
        when(ctx.getAttribute(CONTEXT_ATTRIBUTE_OAUTH_CLIENT_ID)).thenReturn(CLIENT_ID);
        when(ctx.getAttribute(ATTR_USER)).thenReturn("flat-user-value");
        when(request.headers()).thenReturn(headers);

        final TestObserver<Void> obs = cut.onRequest(ctx).test();
        obs.assertComplete();

        verify(ctx).setAttribute(ATTR_USER, "flat-user-value");
    }

    private List<String> toStringList(JsonNode arrayNode) {
        final List<String> values = new java.util.ArrayList<>();
        arrayNode.forEach(node -> values.add(node.asText()));
        return values;
    }

    // ---- Gravitee EL in authorization servers and audiences ----

    private static final String TEMPLATED_AUTHORIZATION_SERVER = "https://idp.example.com/realms/{#request.host.split('[.:]')[0]}";
    private static final String TEMPLATED_AUDIENCE = "api://{#request.host.split('[.:]')[0]}";
    private static final String TENANT_A_HOST = "tenant-a.mcp.example.com:8082";
    private static final String TENANT_B_HOST = "tenant-b.mcp.example.com:8082";
    private static final String TENANT_A_ISSUER = "https://idp.example.com/realms/tenant-a";
    private static final String TENANT_A_AUDIENCE = "api://tenant-a";

    @Test
    void requireSubscription_should_read_the_configured_authorization_servers_without_evaluating_them() {
        when(ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_API_TYPE)).thenReturn("MCP_PROXY");
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(TEMPLATED_AUTHORIZATION_SERVER));

        assertThat(cut.requireSubscription(ctx)).isFalse();
        verify(ctx, never()).getTemplateEngine();
    }

    @Test
    void onWellKnown_should_advertise_the_authorization_servers_resolved_for_the_request() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(
            metadataConfiguration("https://static.example.com/", TEMPLATED_AUTHORIZATION_SERVER, TEMPLATED_AUTHORIZATION_SERVER)
        );
        givenARequestTo(TENANT_A_HOST, ApiType.MCP_PROXY);
        stubWellKnownRequest(
            "/.well-known/oauth-protected-resource/mcp",
            "https://tenant-a.mcp.example.com:8082/.well-known/oauth-protected-resource/mcp"
        );

        final JsonNode json = serveWellKnownDocument();

        assertThat(json.get("resource").asText()).isEqualTo("https://tenant-a.mcp.example.com:8082/mcp");
        assertThat(toStringList(json.get("authorization_servers"))).containsExactly("https://static.example.com/", TENANT_A_ISSUER);
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
            "{#request.host}",
            "https://idp.example.com/realms/{#request.host.split('[.:]')[0]}?tenant=a",
            "https://idp.example.com/realms/{#request.host.split('[.:]')[0]}#a",
            "ftp://idp.example.com/realms/{#request.host.split('[.:]')[0]}",
            "/realms/{#request.host.split('[.:]')[0]}",
            "https://idp.example.com/realms/{#request.host.split('[.:]')[9]}",
            "https://idp.example.com/realms/{#request.host.split(}",
            "{#request.host.matches('nothing')?'https://idp.example.com/':null}",
            "https:{#request.host.split('[.:]')[0]}",
            "https://idp.example.com/realms/../{#request.host.split('[.:]')[0]}",
        }
    )
    void onWellKnown_should_not_serve_a_document_when_no_authorization_server_resolves(String configured) {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(configured));
        givenARequestTo(TENANT_A_HOST, ApiType.MCP_PROXY);
        stubWellKnownRequest(
            "/.well-known/oauth-protected-resource/mcp",
            "https://tenant-a.mcp.example.com:8082/.well-known/oauth-protected-resource/mcp"
        );

        cut.onWellKnown(ctx).test().assertValue(false);
        verify(ctx, never()).response();
    }

    @Test
    void wwwAuthenticate_should_advertise_the_metadata_when_an_authorization_server_resolves() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(TEMPLATED_AUTHORIZATION_SERVER));
        givenARequestTo(TENANT_A_HOST, ApiType.MCP_PROXY);
        when(ctx.getAttribute(ContextAttributes.ATTR_REQUEST_ORIGINAL_URL)).thenReturn("https://tenant-a.mcp.example.com:8082/mcp");
        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        cut.wwwAuthenticate(ctx).test().assertValue(true);

        verify(headers).set(
            HttpHeaderNames.WWW_AUTHENTICATE,
            "Bearer resource_metadata=\"https://tenant-a.mcp.example.com:8082/.well-known/oauth-protected-resource/mcp\""
        );
    }

    @Test
    void wwwAuthenticate_should_challenge_without_a_hint_when_no_authorization_server_resolves() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("{#request.host}"));
        givenARequestTo(TENANT_A_HOST, ApiType.MCP_PROXY);
        lenient()
            .when(ctx.getAttribute(ContextAttributes.ATTR_REQUEST_ORIGINAL_URL))
            .thenReturn("https://tenant-a.mcp.example.com:8082/mcp");
        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        cut.wwwAuthenticate(ctx).test().assertValue(true);

        verify(headers).set(HttpHeaderNames.WWW_AUTHENTICATE, "Bearer");
    }

    @Test
    void should_accept_token_issued_by_the_authorization_server_resolved_for_the_request() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(TEMPLATED_AUTHORIZATION_SERVER));
        when(configuration.getAudiences()).thenReturn(List.of(TEMPLATED_AUDIENCE));
        final TemplateEngine engine = givenARequestTo(TENANT_A_HOST, ApiType.MCP_PROXY);
        stubTokenProcessing(claimsSet(TENANT_A_ISSUER, List.of(TENANT_A_AUDIENCE)));
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();

        verify(engine, times(1)).eval(TEMPLATED_AUTHORIZATION_SERVER, String.class);
        verify(engine, times(1)).eval(TEMPLATED_AUDIENCE, String.class);
    }

    @Test
    void should_resolve_the_authorization_servers_once_per_request() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(TEMPLATED_AUTHORIZATION_SERVER));
        when(configuration.getAudiences()).thenReturn(List.of(TENANT_A_AUDIENCE));
        final TemplateEngine engine = givenARequestTo(TENANT_A_HOST, ApiType.MCP_PROXY);
        stubTokenProcessing(claimsSet(TENANT_A_ISSUER, List.of(TENANT_A_AUDIENCE)));
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        lenient()
            .when(ctx.getAttribute(ContextAttributes.ATTR_REQUEST_ORIGINAL_URL))
            .thenReturn("https://tenant-a.mcp.example.com:8082/mcp");
        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        cut.onRequest(ctx).test().assertComplete();
        cut.wwwAuthenticate(ctx).test().assertValue(true);

        verify(engine, times(1)).eval(TEMPLATED_AUTHORIZATION_SERVER, String.class);
    }

    @Test
    void should_interrupt_with_401_when_token_was_issued_by_the_authorization_server_of_another_host() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(TEMPLATED_AUTHORIZATION_SERVER));
        lenient().when(configuration.getAudiences()).thenReturn(List.of(TENANT_A_AUDIENCE));
        givenARequestTo(TENANT_B_HOST, ApiType.MCP_PROXY);
        stubTokenProcessing(claimsSet(TENANT_A_ISSUER, List.of(TENANT_A_AUDIENCE)));
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_UNTRUSTED_ISSUER);
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
            "{#request.host}",
            "https://idp.example.com/realms/{#request.host.split('[.:]')[0]}?tenant=a",
            "https://idp.example.com/realms/{#request.host.split('[.:]')[9]}",
            "https://idp.example.com/realms/{#request.host.split(}",
            "{#request.host.matches('nothing')?'https://idp.example.com/':null}",
            "https:{#request.host.split('[.:]')[0]}",
            "https://idp.example.com/realms/../{#request.host.split('[.:]')[0]}",
        }
    )
    void should_interrupt_with_401_when_no_authorization_server_resolves(String configured) throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(configured));
        lenient().when(configuration.getAudiences()).thenReturn(List.of(TENANT_A_AUDIENCE));
        givenARequestTo(TENANT_A_HOST, ApiType.MCP_PROXY);
        // A token whose issuer is the raw configured value: the unresolved template must never be trusted.
        stubTokenProcessing(claimsSet(configured, List.of(TENANT_A_AUDIENCE)));
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        assertThat(cut.requireSubscription(ctx)).isFalse();
        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_UNTRUSTED_ISSUER);
    }

    @Test
    void should_accept_token_whose_audience_is_the_one_resolved_for_the_request() throws Exception {
        when(configuration.getAudiences()).thenReturn(List.of(TEMPLATED_AUDIENCE));
        givenARequestTo(TENANT_A_HOST, ApiType.PROXY);
        stubTokenProcessing(claimsSet(ISSUER, List.of("api://another-app", TENANT_A_AUDIENCE)));
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();
    }

    @Test
    void should_interrupt_with_401_when_token_audience_is_the_one_of_another_host() throws Exception {
        when(configuration.getAudiences()).thenReturn(List.of(TEMPLATED_AUDIENCE));
        givenARequestTo(TENANT_B_HOST, ApiType.PROXY);
        stubTokenProcessing(claimsSet(ISSUER, List.of(TENANT_A_AUDIENCE)));
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_INVALID_AUDIENCE);
    }

    /**
     * Audiences that are configured but resolve to nothing restrict the plan to no audience: they never fall back to the
     * "no audience configured" behavior, which accepts any audience on a plan that requires a subscription.
     */
    @ParameterizedTest
    @CsvSource(
        delimiter = '|',
        quoteCharacter = '"',
        value = {
            "PROXY|{#request.headers['X-Missing'][0]}",
            "PROXY|{#request.host.split('[.:]')[9]}",
            "PROXY|{#request.host.split(}",
            "PROXY|{#request.host.matches('nothing')?'api://a':''}",
            "MCP_PROXY|{#request.headers['X-Missing'][0]}",
            "MCP_PROXY|{#request.host.split(}",
        }
    )
    void should_interrupt_with_401_when_configured_audiences_resolve_to_nothing(ApiType apiType, String configured) throws Exception {
        lenient().when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(ISSUER));
        when(configuration.getAudiences()).thenReturn(List.of(configured));
        givenARequestTo(TENANT_A_HOST, apiType);
        // The token carries the raw configured value, an empty one and a real one: none may pass.
        stubTokenProcessing(claimsSet(ISSUER, List.of(configured, "", TENANT_A_AUDIENCE)));
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_INVALID_AUDIENCE);
    }

    @ParameterizedTest
    @CsvSource({ "api://acme,", "api://another-app,invalid_token", "api://{#tenant},invalid_token" })
    void should_apply_the_resolved_audiences_to_a_kafka_connection(String tokenAudience, String expectedError) throws Exception {
        final KafkaConnectionContext kafkaContext = mock(KafkaConnectionContext.class);
        final OAuthBearerValidatorCallback callback = new OAuthBearerValidatorCallback(TOKEN);
        lenient().when(kafkaContext.callbacks()).thenReturn(new Callback[] { callback });
        lenient().when(kafkaContext.getComponent(Environment.class)).thenReturn(new StandardEnvironment());
        lenient().when(kafkaContext.getAttribute(CONTEXT_ATTRIBUTE_TOKEN)).thenReturn(TOKEN);
        final TemplateEngine engine = TemplateEngine.templateEngine();
        engine.getTemplateContext().setVariable("tenant", "acme");
        when(kafkaContext.getTemplateEngine()).thenReturn(engine);
        when(configuration.getAudiences()).thenReturn(List.of("api://{#tenant}"));
        when(jwtProcessorResolver.provide(kafkaContext)).thenReturn(Maybe.just(jwtProcessor));
        when(jwtProcessor.process(any(JWT.class), isNull())).thenReturn(claimsSet(ISSUER, List.of(tokenAudience)));

        cut.authenticate(kafkaContext).test().assertComplete();

        assertThat(callback.errorStatus()).isEqualTo(expectedError);
        assertThat(callback.token() == null).isEqualTo(expectedError != null);
    }

    @Test
    void extractSecurityToken_should_select_the_plan_when_the_issuer_is_the_authorization_server_resolved_for_the_request() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(TEMPLATED_AUTHORIZATION_SERVER));
        givenARequestTo(TENANT_A_HOST, ApiType.MCP_PROXY);
        givenBearerToken(plainToken(TENANT_A_ISSUER));

        cut
            .extractSecurityToken(ctx)
            .test()
            .assertComplete()
            .assertValue(token -> !token.isInvalid() && "unit-test".equals(token.getTokenValue()));
    }

    @Test
    void extractSecurityToken_should_leave_a_token_of_the_authorization_server_of_another_host_to_the_next_plan() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(TEMPLATED_AUTHORIZATION_SERVER));
        givenARequestTo(TENANT_B_HOST, ApiType.MCP_PROXY);
        givenBearerToken(plainToken(TENANT_A_ISSUER));

        cut.extractSecurityToken(ctx).test().assertComplete().assertValue(SecurityToken::isInvalid);
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
            "{#request.host}",
            "https://idp.example.com/realms/{#request.host.split('[.:]')[0]}?tenant=a",
            "https://idp.example.com/realms/{#request.host.split('[.:]')[9]}",
            "https://idp.example.com/realms/{#request.host.split(}",
            "{#request.host.matches('nothing')?'https://idp.example.com/':null}",
            "https:{#request.host.split('[.:]')[0]}",
            "https://idp.example.com/realms/../{#request.host.split('[.:]')[0]}",
        }
    )
    void extractSecurityToken_should_take_no_token_when_no_authorization_server_resolves(String configured) {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(configured));
        givenARequestTo(TENANT_A_HOST, ApiType.MCP_PROXY);
        // A token whose issuer is the raw configured value: the unresolved template must never select the plan.
        givenBearerToken(plainToken(configured));

        cut.extractSecurityToken(ctx).test().assertComplete().assertValue(SecurityToken::isInvalid);
    }

    @Test
    void extractSecurityToken_should_take_no_token_without_issuer_when_authorization_servers_are_templated() {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(TEMPLATED_AUTHORIZATION_SERVER));
        givenARequestTo(TENANT_A_HOST, ApiType.MCP_PROXY);
        givenBearerToken(plainToken(null));

        cut.extractSecurityToken(ctx).test().assertComplete().assertValue(SecurityToken::isInvalid);
    }

    @Test
    void should_interrupt_with_401_when_token_carries_no_issuer_and_authorization_servers_are_templated() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(TEMPLATED_AUTHORIZATION_SERVER));
        lenient().when(configuration.getAudiences()).thenReturn(List.of(TENANT_A_AUDIENCE));
        givenARequestTo(TENANT_A_HOST, ApiType.MCP_PROXY);
        stubTokenProcessing(claimsSet(null, List.of(TENANT_A_AUDIENCE)));
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        when(ctx.interruptWith(any())).thenReturn(Completable.error(new RuntimeException(MOCK_EXCEPTION)));

        cut.onRequest(ctx).test().assertError(Throwable.class);

        verifyInterruptedWithKey(JWT_UNTRUSTED_ISSUER);
    }

    @Test
    void should_resolve_the_authorization_servers_once_for_plan_selection_and_validation() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration(TEMPLATED_AUTHORIZATION_SERVER));
        when(configuration.getAudiences()).thenReturn(List.of(TENANT_A_AUDIENCE));
        final TemplateEngine engine = givenARequestTo(TENANT_A_HOST, ApiType.MCP_PROXY);
        givenBearerToken(plainToken(TENANT_A_ISSUER));
        cut
            .extractSecurityToken(ctx)
            .test()
            .assertValue(token -> !token.isInvalid());

        stubTokenProcessing(claimsSet(TENANT_A_ISSUER, List.of(TENANT_A_AUDIENCE)));
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        cut.onRequest(ctx).test().assertComplete();

        verify(engine, times(1)).eval(TEMPLATED_AUTHORIZATION_SERVER, String.class);
    }

    private static String plainToken(String issuer) {
        return new PlainJWT(new JWTClaimsSet.Builder().issuer(issuer).subject("unit-test").audience("unit-test").build()).serialize();
    }

    /**
     * Regression guard for configurations without any expression: they behave as before EL support was added, and the
     * template engine is never reached on any path.
     */
    @Test
    void static_configuration_should_never_reach_the_template_engine() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("https://my-tenant.logto.app/oidc"));
        when(configuration.getAudiences()).thenReturn(List.of("api://mcp-server"));
        givenAnMcpProxy();
        stubTokenProcessing(claimsSet("https://my-tenant.logto.app/oidc", List.of("api://mcp-server")));
        when(ctx.metrics()).thenReturn(mock(Metrics.class));
        lenient().when(ctx.getAttribute(ContextAttributes.ATTR_REQUEST_ORIGINAL_URL)).thenReturn("https://gateway.example.com/mcp");
        final HttpHeaders headers = mock(HttpHeaders.class);
        when(ctx.response()).thenReturn(response);
        when(response.headers()).thenReturn(headers);

        assertThat(cut.requireSubscription(ctx)).isFalse();
        // TOKEN is issued by another issuer: the static list still leaves it to the next plan.
        cut.extractSecurityToken(ctx).test().assertValue(SecurityToken::isInvalid);
        cut.onRequest(ctx).test().assertComplete();
        cut.wwwAuthenticate(ctx).test().assertValue(true);

        verify(headers).set(
            HttpHeaderNames.WWW_AUTHENTICATE,
            "Bearer resource_metadata=\"https://gateway.example.com/.well-known/oauth-protected-resource/mcp\""
        );
        verify(ctx, never()).getTemplateEngine();
        verify(ctx, never()).putInternalAttribute(any(), any());
        verify(ctx, never()).setInternalAttribute(any(), any());
    }

    /**
     * Static entries are advertised and trusted exactly as configured, stripped of surrounding whitespace: no URL check and no
     * deduplication, which only apply to the values an expression produces.
     */
    @Test
    void static_authorization_servers_should_be_advertised_and_trusted_as_configured() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(
            metadataConfiguration("https://my-tenant.logto.app/oidc", " urn:example:issuer ", "https://my-tenant.logto.app/oidc")
        );
        stubWellKnownRequest(
            "/.well-known/oauth-protected-resource/mcp",
            "https://gateway.example.com/.well-known/oauth-protected-resource/mcp"
        );

        assertThat(toStringList(serveWellKnownDocument().get("authorization_servers"))).containsExactly(
            "https://my-tenant.logto.app/oidc",
            "urn:example:issuer",
            "https://my-tenant.logto.app/oidc"
        );
        verify(ctx, never()).getTemplateEngine();
    }

    @Test
    void static_authorization_server_that_is_not_a_url_should_still_be_trusted() throws Exception {
        when(configuration.getProtectedResourceMetadata()).thenReturn(metadataConfiguration("urn:example:issuer"));
        when(configuration.getAudiences()).thenReturn(List.of("api://mcp-server"));
        givenAnMcpProxy();
        stubTokenProcessing(claimsSet("urn:example:issuer", List.of("api://mcp-server")));
        when(ctx.metrics()).thenReturn(mock(Metrics.class));

        cut.onRequest(ctx).test().assertComplete();
    }

    /**
     * Backs the context's internal attributes with a map and exposes {@code #request} to the real template engine, as the
     * gateway does. The returned engine is a spy, to count evaluations.
     */
    private TemplateEngine givenARequestTo(String host, ApiType apiType) {
        final Map<String, Object> internalAttributes = new HashMap<>();
        internalAttributes.put(InternalContextAttributes.ATTR_INTERNAL_API_TYPE, apiType.name());
        lenient()
            .when(ctx.getInternalAttribute(anyString()))
            .thenAnswer(invocation -> internalAttributes.get(invocation.<String>getArgument(0)));
        lenient()
            .doAnswer(invocation -> internalAttributes.put(invocation.getArgument(0), invocation.getArgument(1)))
            .when(ctx)
            .putInternalAttribute(anyString(), any());
        lenient().when(request.host()).thenReturn(host);
        final TemplateEngine engine = spy(TemplateEngine.templateEngine());
        engine.getTemplateContext().setVariable("request", new EvaluableRequest(request));
        lenient().when(ctx.getTemplateEngine()).thenReturn(engine);
        return engine;
    }

    private void verifyMetricsAttributesAndHeaders(Metrics metrics, HttpHeaders headers, String expectedClientId, String expectedSubject) {
        // Verify context attributes.
        verify(ctx).setAttribute(CONTEXT_ATTRIBUTE_TOKEN, TOKEN);
        verify(ctx).setAttribute(CONTEXT_ATTRIBUTE_OAUTH_CLIENT_ID, expectedClientId);
        verify(ctx).setAttribute(ATTR_USER, expectedSubject);

        // Verify metrics.
        verify(metrics).setUser(expectedSubject);
        verify(metrics).setSecurityType(JWT);
        verify(metrics).setSecurityToken(expectedClientId);

        // Verify request headers.
        verify(headers).remove(io.vertx.rxjava3.core.http.HttpHeaders.AUTHORIZATION);
    }
}
