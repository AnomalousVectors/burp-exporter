package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.stream.Stream;

import javax.net.ssl.SSLSocket;

import org.apache.hc.core5.ssl.SSLContextBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** Exercises fixed synthetic keys without generating identities or accessing the external lab. */
class SearchClientPrivateKeyTest {
    private static final String PASSPHRASE = "fixture-only";

    @TempDir
    private Path directory;

    static Stream<Arguments> algorithmsAndEncodings() {
        return Stream.of("RSA", "EC", "DSA")
                .flatMap(algorithm -> Stream.of("DER", "PEM")
                        .map(encoding -> Arguments.of(algorithm, encoding)));
    }

    static Stream<Arguments> rejectedPassphrases() {
        return encryptedKeyCases().flatMap(arguments -> Stream.of("", "wrong-passphrase")
                .map(passphrase -> Arguments.of(arguments.get()[0], arguments.get()[1], arguments.get()[2], passphrase)));
    }

    static Stream<Arguments> encryptedKeyCases() {
        return algorithmsAndEncodings().flatMap(arguments -> Stream.of("encryptedPkcs8", "pbes2EncryptedPkcs8")
                .map(field -> Arguments.of(arguments.get()[0], arguments.get()[1], field)));
    }

    @ParameterizedTest
    @MethodSource("algorithmsAndEncodings")
    void unencryptedPkcs8_loadsTheExactKeyAndMatchingCertificate(String algorithm, String encoding)
            throws Exception {
        JsonNode identity = identity(algorithm);
        byte[] key = decode(identity, "privateKeyPkcs8");
        byte[] certificate = decode(identity, "certificateDer");
        SearchAuth auth = writeAuth(certificate, encoded(encoding, "PRIVATE KEY", key), "");

        assertLoadedIdentity(auth, key, certificate, "");
    }

    @ParameterizedTest
    @MethodSource("encryptedKeyCases")
    void encryptedPkcs8_acceptsTheCorrectPassphrase(String algorithm, String encoding, String keyField)
            throws Exception {
        JsonNode identity = identity(algorithm);
        byte[] key = decode(identity, "privateKeyPkcs8");
        byte[] certificate = decode(identity, "certificateDer");
        SearchAuth auth = writeAuth(certificate,
                encoded(encoding, "ENCRYPTED PRIVATE KEY", decode(identity, keyField)), PASSPHRASE);

        assertLoadedIdentity(auth, key, certificate, PASSPHRASE);
    }

    @ParameterizedTest
    @MethodSource("rejectedPassphrases")
    void encryptedPkcs8_rejectsWrongOrMissingPassphrasesWithoutChangingFiles(
            String algorithm, String encoding, String keyField, String passphrase) throws Exception {
        JsonNode identity = identity(algorithm);
        byte[] certificate = decode(identity, "certificateDer");
        byte[] keyFile = encoded(encoding, "ENCRYPTED PRIVATE KEY", decode(identity, keyField));
        SearchAuth auth = writeAuth(certificate, keyFile, passphrase);

        assertThatThrownBy(() -> auth.loadClientKeyMaterial(SSLContextBuilder.create()))
                .isInstanceOf(GeneralSecurityException.class);
        assertSelectedFilesUnchanged(certificate, keyFile);
    }

    @Test
    void rsaPkcs1Pem_loadsTheSameIdentityAsPkcs8() throws Exception {
        JsonNode identity = identity("RSA");
        byte[] certificate = decode(identity, "certificateDer");
        SearchAuth auth = writeAuth(certificate,
                encoded("PEM", "RSA PRIVATE KEY", decode(identity, "privateKeyPkcs1")), "");

        assertLoadedIdentity(auth, decode(identity, "privateKeyPkcs8"), certificate, "");
    }

    @ParameterizedTest
    @ValueSource(strings = {"empty", "truncated", "unreadable"})
    void invalidPrivateKeyFailsWithoutChangingSelectedFiles(String scenario) throws Exception {
        byte[] certificate = decode(identity("RSA"), "certificateDer");
        byte[] keyFile = switch (scenario) {
            case "empty" -> new byte[0];
            case "truncated" -> new byte[]{0x30, (byte) 0x82, 0x01};
            case "unreadable" -> "not a private key".getBytes(StandardCharsets.US_ASCII);
            default -> throw new IllegalArgumentException(scenario);
        };
        SearchAuth auth = writeAuth(certificate, keyFile, "");

        assertThatThrownBy(() -> auth.loadClientKeyMaterial(SSLContextBuilder.create()))
                .isInstanceOf(GeneralSecurityException.class);
        assertSelectedFilesUnchanged(certificate, keyFile);
    }

    @ParameterizedTest
    @ValueSource(strings = {"RSA", "EC", "DSA"})
    void mismatchedKeyCannotAuthenticateEvenWhenItsCertificateIsTrusted(String algorithm) throws Exception {
        byte[] certificate;
        try (var input = getClass().getResourceAsStream("/tls/different-server.pem")) {
            assertThat(input).isNotNull();
            certificate = input.readAllBytes();
        }
        byte[] keyFile = decode(identity(algorithm), "privateKeyPkcs8");
        SearchAuth auth = writeAuth(certificate, keyFile, "");
        // The server trusts the selected certificate, so only possession of its key can authenticate.
        try (TlsTestServer server = TlsTestServer.startWithClientRoot(certificate)) {
            assertThatThrownBy(() -> {
                SSLContextBuilder builder = SSLContextBuilder.create().loadTrustMaterial((chain, type) -> true);
                auth.loadClientKeyMaterial(builder);
                var context = builder.build();
                try (SSLSocket socket = (SSLSocket) context.getSocketFactory()
                        .createSocket("localhost", server.port())) {
                    socket.setSoTimeout(2_000);
                    socket.startHandshake();
                    socket.getOutputStream().write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
                            .getBytes(StandardCharsets.US_ASCII));
                    socket.getInputStream().read();
                }
            }).isInstanceOfAny(IOException.class, GeneralSecurityException.class);
            assertThat(server.clientChainLength()).isZero();
        }
        assertSelectedFilesUnchanged(certificate, keyFile);
    }

    private void assertLoadedIdentity(SearchAuth auth, byte[] expectedKey, byte[] expectedCertificate,
            String passphrase) throws Exception {
        byte[] keyFile = Files.readAllBytes(directory.resolve("client-key"));
        SSLContextBuilder builder = spy(SSLContextBuilder.create());
        auth.loadClientKeyMaterial(builder);
        assertThat(builder.build()).isNotNull();
        ArgumentCaptor<KeyStore> storeCaptor = ArgumentCaptor.forClass(KeyStore.class);
        ArgumentCaptor<char[]> passwordCaptor = ArgumentCaptor.forClass(char[].class);
        verify(builder).loadKeyMaterial(storeCaptor.capture(), passwordCaptor.capture());
        KeyStore store = storeCaptor.getValue();
        String alias = store.aliases().nextElement();
        PrivateKey key = (PrivateKey) store.getKey(alias, passphrase.toCharArray());
        X509Certificate certificate = (X509Certificate) store.getCertificate(alias);
        assertThat(key.getEncoded()).isEqualTo(expectedKey);
        assertThat(certificate.getEncoded()).isEqualTo(expectedCertificate);
        assertThat(passwordCaptor.getValue()).isEqualTo(new char[passphrase.length()]);

        String signatureAlgorithm = switch (key.getAlgorithm()) {
            case "RSA" -> "SHA256withRSA";
            case "EC" -> "SHA256withECDSA";
            case "DSA" -> "SHA256withDSA";
            default -> throw new IllegalArgumentException(key.getAlgorithm());
        };
        Signature proof = Signature.getInstance(signatureAlgorithm);
        byte[] message = "fixed test identity".getBytes(StandardCharsets.US_ASCII);
        proof.initSign(key);
        proof.update(message);
        byte[] signature = proof.sign();
        proof.initVerify(certificate);
        proof.update(message);
        assertThat(proof.verify(signature)).isTrue();
        assertSelectedFilesUnchanged(expectedCertificate, keyFile);
    }

    private SearchAuth writeAuth(byte[] certificate, byte[] key, String passphrase) throws IOException {
        Path certificatePath = directory.resolve("client-certificate");
        Path keyPath = directory.resolve("client-key");
        Files.write(certificatePath, certificate);
        Files.write(keyPath, key);
        return SearchAuth.certificate(certificatePath.toString(), keyPath.toString(), passphrase);
    }

    private void assertSelectedFilesUnchanged(byte[] certificate, byte[] key) throws IOException {
        assertThat(Files.readAllBytes(directory.resolve("client-certificate"))).isEqualTo(certificate);
        assertThat(Files.readAllBytes(directory.resolve("client-key"))).isEqualTo(key);
    }

    private static JsonNode identity(String algorithm) throws IOException {
        try (var input = SearchClientPrivateKeyTest.class.getResourceAsStream("/tls/client-key-fixtures.json")) {
            if (input == null) throw new IOException("Missing fixed client-key fixtures.");
            for (JsonNode identity : new ObjectMapper().readTree(input).path("identities")) {
                if (identity.path("algorithm").asString().equals(algorithm)) return identity;
            }
        }
        throw new IOException("Missing fixed client-key identity: " + algorithm);
    }

    private static byte[] decode(JsonNode identity, String field) {
        return Base64.getDecoder().decode(identity.path(field).asString());
    }

    private static byte[] encoded(String encoding, String label, byte[] bytes) {
        if (encoding.equals("DER")) return bytes;
        return ("-----BEGIN " + label + "-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(bytes)
                + "\n-----END " + label + "-----\n").getBytes(StandardCharsets.US_ASCII);
    }
}
