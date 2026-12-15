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

import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.ok;
import static io.gravitee.policy.jwt.alg.Signature.RSA_RS256;
import static io.gravitee.policy.v3.jwt.resolver.KeyResolver.JWKS_URL;
import static io.vertx.core.http.HttpMethod.GET;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.gravitee.apim.gateway.tests.sdk.AbstractPolicyTest;
import io.gravitee.apim.gateway.tests.sdk.annotations.DeployApi;
import io.gravitee.definition.model.Api;
import io.gravitee.definition.model.Plan;
import io.gravitee.gateway.api.service.Subscription;
import io.gravitee.gateway.api.service.SubscriptionService;
import io.gravitee.policy.helpers.SelfSignedHttpsServer;
import io.gravitee.policy.jwt.configuration.JWTPolicyConfiguration;
import io.gravitee.policy.jwt.configuration.SslConfiguration;
import io.vertx.rxjava3.core.http.HttpClient;
import io.vertx.rxjava3.core.http.HttpClientResponse;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.mockito.stubbing.OngoingStubbing;

/**
 * A self-signed JWKS endpoint, with its certificate in the configured trust store: the token is accepted. Each
 * subclass runs it on one execution engine, with its own JWKS server.
 */
@DeployApi("/apis/jwt.json")
public abstract class AbstractJwksUrlTlsTrustStoreIntegrationTest extends AbstractPolicyTest<JWTPolicy, JWTPolicyConfiguration> {

    protected static final String CLIENT_ID = "my-test-client-id";
    protected static final String PLAN_ID = "plan-id";
    protected static final RSAKey RSA_KEY = generateKey();

    /**
     * @return the JWKS server of the concrete class, serving {@link #RSA_KEY} (see {@link #startJwksServer()}).
     */
    protected abstract SelfSignedHttpsServer jwksServer();

    /**
     * Stubs the subscription lookup, which differs between the execution engines.
     */
    protected OngoingStubbing<Optional<Subscription>> whenSearchingSubscription(String plan) {
        return when(getBean(SubscriptionService.class).getByApiAndSecurityToken(any(), any(), eq(plan)));
    }

    @Override
    public void configureApi(Api api) {
        Plan jwtPlan = new Plan();
        jwtPlan.setId(PLAN_ID);
        jwtPlan.setApi(api.getId());
        jwtPlan.setSecurity("JWT");
        jwtPlan.setStatus("PUBLISHED");

        JWTPolicyConfiguration configuration = new JWTPolicyConfiguration();
        configuration.setSignature(RSA_RS256);
        configuration.setPublicKeyResolver(JWKS_URL);
        configuration.setResolverParameter(jwksServer().url("/jwks.json"));
        configuration.setSsl(
            new SslConfiguration(
                false,
                new SslConfiguration.TrustStore(SslConfiguration.TrustStoreType.PEM, jwksServer().certificatePath(), null, null)
            )
        );
        try {
            jwtPlan.setSecurityDefinition(new ObjectMapper().writeValueAsString(configuration));
        } catch (JsonProcessingException e) {
            throw new RuntimeException("Failed to set JWT policy configuration", e);
        }

        api.setPlans(Collections.singletonList(jwtPlan));
    }

    @Test
    void should_accept_a_token_whose_keys_come_from_a_trusted_certificate(HttpClient httpClient) throws Exception {
        assertThat(statusOf(httpClient)).isEqualTo(200);
        assertThat(jwksServer().servedRequests()).isPositive();
    }

    private int statusOf(HttpClient httpClient) throws Exception {
        wiremock.stubFor(get("/team").willReturn(ok()));
        Subscription subscription = new Subscription();
        subscription.setApplication("application-id");
        subscription.setId("subscription-id");
        subscription.setPlan(PLAN_ID);
        whenSearchingSubscription(PLAN_ID).thenReturn(Optional.of(subscription));
        String jwtToken = jsonWebToken();

        return httpClient
            .rxRequest(GET, "/test")
            .flatMap(request -> request.putHeader("Authorization", "Bearer " + jwtToken).rxSend())
            .map(HttpClientResponse::statusCode)
            .blockingGet();
    }

    protected static String jsonWebToken() throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
            .claim("client_id", CLIENT_ID)
            .expirationTime(Date.from(Instant.now().plusSeconds(5000)))
            .build();
        SignedJWT signedJWT = new SignedJWT(new JWSHeader.Builder(RSA_RS256.getAlg()).keyID(RSA_KEY.getKeyID()).build(), claims);
        signedJWT.sign(new RSASSASigner(RSA_KEY));
        return signedJWT.serialize();
    }

    private static RSAKey generateKey() {
        try {
            return new RSAKeyGenerator(2048).keyID("test-key").generate();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    protected static SelfSignedHttpsServer startJwksServer() {
        try {
            return SelfSignedHttpsServer.serving(new JWKSet(RSA_KEY.toPublicJWK()).toString(), "application/json");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
