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
package io.gravitee.policy.processing;

import com.nimbusds.jwt.proc.JWTProcessor;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

/** Scope under which a {@link JWTClaimsSetValidator} caches claims. */
public final class ClaimsCacheScope {

    /** Nothing is cached under this scope. */
    public static final ClaimsCacheScope NONE = new ClaimsCacheScope(null);

    private final Object verifier;

    private ClaimsCacheScope(Object verifier) {
        this.verifier = verifier;
    }

    /** Scope of a processor instance. */
    public static ClaimsCacheScope ofProcessor(JWTProcessor<?> processor) {
        return new ClaimsCacheScope(Objects.requireNonNull(processor));
    }

    /** Scope of a resolved key or JWKS URL. Only a digest is retained. */
    public static ClaimsCacheScope ofKeySource(String resolvedKeyOrJwksUrl) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(resolvedKeyOrJwksUrl.getBytes(StandardCharsets.UTF_8));
            return new ClaimsCacheScope(HexFormat.of().formatHex(digest));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    boolean isNone() {
        return verifier == null;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof ClaimsCacheScope that && Objects.equals(verifier, that.verifier);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(verifier);
    }

    @Override
    public String toString() {
        return "ClaimsCacheScope[redacted]";
    }
}
