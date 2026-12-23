package com.dfbnc.sockets.secure;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Date;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLParameters;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * TLS client that hands its output back as bytes rather than sending it, so
 * that tests can decide exactly how records are grouped into packets.
 */
public class TlsTestClient {
    /** Server context, shared as generating keys is slow. */
    private static SSLContext serverContext;

    private final SSLEngine engine;
    /** Received data that has not been decrypted yet. */
    private ByteBuffer in = ByteBuffer.allocate(0);
    /** Decrypted data. */
    private final ByteArrayOutputStream received = new ByteArrayOutputStream();

    public TlsTestClient(final String protocol) throws Exception {
        final SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, TrustingTrustManager.getTrustingTrustManagers(), new SecureRandom());
        engine = context.createSSLEngine();
        engine.setUseClientMode(true);
        engine.setEnabledProtocols(new String[]{protocol});
        engine.beginHandshake();
    }

    /**
     * Limit the size of the records we send.
     *
     * If the server asks for a certificate, Java puts its (empty) reply in the
     * same record as Finished, where OpenSSL uses two. That changes how the
     * server's SSLEngine steps through the end of the handshake, so use small
     * records to get the same steps that OpenSSL clients cause.
     */
    public void setMaximumPacketSize(final int size) throws Exception {
        final SSLParameters parameters = engine.getSSLParameters();
        // Added in Java 9, but we compile for Java 8.
        SSLParameters.class.getMethod("setMaximumPacketSize", int.class).invoke(parameters, size);
        engine.setSSLParameters(parameters);
    }

    /** Get a server context that uses a throwaway self-signed certificate. */
    public static synchronized SSLContext getServerContext() throws Exception {
        if (serverContext == null) {
            final KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            final KeyPair keys = generator.generateKeyPair();

            final X500Name name = new X500Name("CN=localhost");
            final long now = System.currentTimeMillis();
            final X509Certificate cert = new JcaX509CertificateConverter().getCertificate(
                    new JcaX509v3CertificateBuilder(name, BigInteger.ONE, new Date(now - 86400000L),
                            new Date(now + 86400000L), name, keys.getPublic())
                            .build(new JcaContentSignerBuilder("SHA256withRSA").build(keys.getPrivate())));

            final char[] password = "test".toCharArray();
            final KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            ks.setKeyEntry("key", keys.getPrivate(), password, new X509Certificate[]{cert});
            final KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
            kmf.init(ks, password);

            serverContext = SSLContext.getInstance("TLS");
            serverContext.init(kmf.getKeyManagers(), TrustingTrustManager.getTrustingTrustManagers(), new SecureRandom());
        }
        return serverContext;
    }

    /** Has the client's side of the handshake finished? */
    public boolean isHandshakeDone() {
        return engine.getHandshakeStatus() == HandshakeStatus.NOT_HANDSHAKING;
    }

    /** Get everything decrypted so far. */
    public String getReceived() {
        return new String(received.toByteArray(), StandardCharsets.UTF_8);
    }

    /**
     * Process data from the server.
     *
     * @param data Data from the server, may be empty to start the handshake.
     * @return Any handshake data to send in response.
     */
    public byte[] handle(final byte[] data) throws IOException {
        final ByteBuffer joined = ByteBuffer.allocate(in.remaining() + data.length);
        joined.put(in).put(data);
        ((Buffer) joined).flip();
        in = joined;

        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        while (true) {
            final HandshakeStatus status = engine.getHandshakeStatus();
            if (status == HandshakeStatus.NEED_TASK) {
                engine.getDelegatedTask().run();
            } else if (status == HandshakeStatus.NEED_WRAP) {
                out.write(wrap(ByteBuffer.allocate(0)));
            } else {
                final ByteBuffer app = ByteBuffer.allocate(engine.getSession().getApplicationBufferSize());
                final SSLEngineResult result = engine.unwrap(in, app);
                received.write(app.array(), 0, app.position());
                if (result.getStatus() != SSLEngineResult.Status.OK) {
                    return out.toByteArray();
                }
            }
        }
    }

    /** Encrypt the given text as a single record. */
    public byte[] record(final String text) throws IOException {
        return wrap(ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8)));
    }

    /** Get a close_notify record. */
    public byte[] closeNotify() throws IOException {
        engine.closeOutbound();
        return wrap(ByteBuffer.allocate(0));
    }

    private byte[] wrap(final ByteBuffer data) throws IOException {
        final ByteBuffer out = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
        engine.wrap(data, out);
        if (data.hasRemaining()) {
            throw new IOException("Data did not fit in a single record.");
        }
        final byte[] result = new byte[out.position()];
        System.arraycopy(out.array(), 0, result, 0, result.length);
        return result;
    }

    /** Join byte arrays together, to send them as one packet. */
    public static byte[] join(final byte[]... parts) {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (final byte[] part : parts) {
            out.write(part, 0, part.length);
        }
        return out.toByteArray();
    }
}
