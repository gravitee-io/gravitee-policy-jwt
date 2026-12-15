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
package io.gravitee.policy.helpers;

import io.vertx.core.Vertx;
import io.vertx.core.http.HttpServer;
import io.vertx.core.http.HttpServerOptions;
import io.vertx.core.net.SelfSignedCertificate;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.Base64;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLHandshakeException;

/**
 * An HTTPS server on localhost with its own self-signed certificate, which no default trust store contains.
 */
public final class SelfSignedHttpsServer implements AutoCloseable {

    public static final String TRUST_STORE_PASSWORD = "changeit";

    private final Vertx vertx;
    private final HttpServer server;
    private final SelfSignedCertificate certificate;
    private final AtomicInteger servedRequests = new AtomicInteger();

    private SelfSignedHttpsServer(String body, String contentType) throws Exception {
        vertx = Vertx.vertx();
        certificate = SelfSignedCertificate.create("localhost");
        server = vertx
            .createHttpServer(new HttpServerOptions().setSsl(true).setKeyCertOptions(certificate.keyCertOptions()))
            .requestHandler(request -> {
                servedRequests.incrementAndGet();
                request.response().putHeader("Content-Type", contentType).end(body);
            })
            .listen(0, "localhost")
            .toCompletionStage()
            .toCompletableFuture()
            .get(10, TimeUnit.SECONDS);
    }

    public static SelfSignedHttpsServer serving(String body, String contentType) throws Exception {
        return new SelfSignedHttpsServer(body, contentType);
    }

    public String url(String path) {
        return "https://localhost:" + server.actualPort() + path;
    }

    /**
     * @return a URL whose host (an IP address) the certificate, issued for "localhost", doesn't match.
     */
    public String urlByIpAddress(String path) {
        return "https://127.0.0.1:" + server.actualPort() + path;
    }

    /**
     * @return whether the failure is a refused TLS handshake, rather than any other failure.
     */
    public static boolean isHandshakeFailure(Throwable throwable) {
        for (Throwable cause = throwable; cause != null; cause = cause.getCause()) {
            if (cause instanceof SSLHandshakeException) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return how many requests reached the handler, i.e. completed the TLS handshake.
     */
    public int servedRequests() {
        return servedRequests.get();
    }

    public String certificatePath() {
        return certificate.certificatePath();
    }

    public String certificatePem() throws Exception {
        return Files.readString(Path.of(certificate.certificatePath()));
    }

    /**
     * @param type JKS or PKCS12
     * @return a trust store holding this server's certificate, written to a temporary file.
     */
    public Path trustStoreFile(String type) throws Exception {
        Path file = Files.createTempFile("jwt-policy-truststore", "." + type.toLowerCase());
        Files.write(file, trustStore(type));
        file.toFile().deleteOnExit();
        return file;
    }

    /**
     * @param type JKS or PKCS12
     * @return a trust store holding this server's certificate, base64-encoded.
     */
    public String trustStoreBase64(String type) throws Exception {
        return Base64.getEncoder().encodeToString(trustStore(type));
    }

    private byte[] trustStore(String type) throws Exception {
        Certificate cert;
        try (InputStream in = Files.newInputStream(Path.of(certificate.certificatePath()))) {
            cert = CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
        KeyStore keyStore = KeyStore.getInstance(type);
        keyStore.load(null, null);
        keyStore.setCertificateEntry("server", cert);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        keyStore.store(out, TRUST_STORE_PASSWORD.toCharArray());
        return out.toByteArray();
    }

    @Override
    public void close() throws Exception {
        vertx.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
        certificate.delete();
    }
}
