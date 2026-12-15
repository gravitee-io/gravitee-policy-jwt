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
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.ok;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static io.gravitee.policy.jwt.alg.Signature.HMAC_HS256;
import static io.gravitee.policy.v3.jwt.resolver.KeyResolver.GIVEN_KEY;
import static io.vertx.core.http.HttpMethod.GET;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.gravitee.apim.gateway.tests.sdk.AbstractPolicyTest;
import io.gravitee.apim.gateway.tests.sdk.annotations.DeployApi;
import io.gravitee.apim.gateway.tests.sdk.annotations.GatewayTest;
import io.gravitee.definition.model.Api;
import io.gravitee.definition.model.Plan;
import io.gravitee.gateway.api.service.Subscription;
import io.gravitee.gateway.api.service.SubscriptionService;
import io.gravitee.policy.jwt.configuration.JWTPolicyConfiguration;
import io.vertx.rxjava3.core.http.HttpClient;
import io.vertx.rxjava3.core.http.HttpClientResponse;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.stubbing.OngoingStubbing;

@GatewayTest
@DeployApi("/apis/jwt.json")
public class JwtPolicyV4EmulationEngineAudienceIntegrationTest extends AbstractPolicyTest<JWTPolicy, JWTPolicyConfiguration> {

    protected static final String PLAN_ID = "plan-id";
    private static final String AUDIENCE = "api://my-api";
    private static final String SECRET = UUID.randomUUID().toString();

    @Override
    public void configureApi(Api api) {
        JWTPolicyConfiguration configuration = new JWTPolicyConfiguration();
        configuration.setSignature(HMAC_HS256);
        configuration.setResolverParameter(SECRET);
        configuration.setPublicKeyResolver(GIVEN_KEY);
        configuration.setAudiences(List.of(AUDIENCE));

        Plan plan = new Plan();
        plan.setId(PLAN_ID);
        plan.setApi(api.getId());
        plan.setSecurity("JWT");
        plan.setStatus("PUBLISHED");
        try {
            plan.setSecurityDefinition(new ObjectMapper().writeValueAsString(configuration));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
        api.setPlans(Collections.singletonList(plan));
    }

    @ParameterizedTest
    @CsvSource({ AUDIENCE + ",200", "api://another-api,401" })
    void should_apply_the_configured_audiences(String audience, int status, HttpClient httpClient) throws Exception {
        wiremock.stubFor(get("/team").willReturn(ok("response from backend")));
        Subscription subscription = new Subscription();
        subscription.setApplication("application-id");
        subscription.setId("subscription-id");
        subscription.setPlan(PLAN_ID);
        whenSearchingSubscription().thenReturn(Optional.of(subscription));
        String token = token(audience);

        int answered = httpClient
            .rxRequest(GET, "/test")
            .flatMap(request -> request.putHeader("Authorization", "Bearer " + token).rxSend())
            .map(HttpClientResponse::statusCode)
            .blockingGet();

        assertThat(answered).isEqualTo(status);
        wiremock.verify(status == 200 ? 1 : 0, getRequestedFor(urlPathEqualTo("/team")));
    }

    protected OngoingStubbing<Optional<Subscription>> whenSearchingSubscription() {
        return when(getBean(SubscriptionService.class).getByApiAndSecurityToken(eq("my-api"), any(), eq(PLAN_ID)));
    }

    private static String token(String audience) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
            .claim("client_id", "my-client")
            .audience(audience)
            .expirationTime(Date.from(Instant.now().plusSeconds(600)))
            .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader(HMAC_HS256.getAlg()), claims);
        jwt.sign(new MACSigner(SECRET));
        return jwt.serialize();
    }
}
