package com.dfbnc.sockets.secure;

import java.io.ByteArrayOutputStream;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.channels.ByteChannel;
import java.nio.channels.ClosedChannelException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import javax.net.ssl.SSLEngine;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static com.dfbnc.sockets.secure.TlsTestClient.join;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SSLByteChannelTest {
    private static final String TLS12 = "TLSv1.2";
    private static final String TLS13 = "TLSv1.3";

    private final MemoryChannel network = new MemoryChannel();
    private TlsTestClient client;
    private SSLByteChannel server;
    private int handshakes = 0;
    /** Result of the last read() made by readAll() */
    private int lastRead;

    @ParameterizedTest
    @ValueSource(strings = {TLS12, TLS13})
    void readsDataSentWithFinished(final String protocol) throws Exception {
        final byte[] finished = handshakeUntilFinished(protocol);

        network.receive(join(finished, client.record("NICK t\r\n"), client.record("USER t\r\n")));

        assertEquals("NICK t\r\nUSER t\r\n", readAll());
        assertEquals(0, lastRead);
        assertEquals(1, handshakes);
    }

    @ParameterizedTest
    @ValueSource(strings = {TLS12, TLS13})
    void readsSeveralRecordsFromOnePacket(final String protocol) throws Exception {
        handshake(protocol);

        network.receive(join(client.record("one\n"), client.record("two\n"), client.record("three\n")));

        assertEquals("one\ntwo\nthree\n", readAll());
        assertEquals(1, handshakes);
    }

    @ParameterizedTest
    @ValueSource(strings = {TLS12, TLS13})
    void readsPayloadsLargerThanTheCallersBuffer(final String protocol) throws Exception {
        handshake(protocol);
        final String large = repeat('a', 5000);
        final String largest = repeat('b', 16000);

        network.receive(join(client.record(large), client.record(largest), client.record("end")));

        assertEquals(large + largest + "end", readAll());
    }

    @ParameterizedTest
    @ValueSource(strings = {TLS12, TLS13})
    void readsRecordSplitAcrossPackets(final String protocol) throws Exception {
        handshake(protocol);
        final byte[] first = client.record("first\n");
        final byte[] second = client.record("second\n");
        final byte[] third = client.record("third\n");

        network.receive(join(first, Arrays.copyOf(second, 10)));
        assertEquals("first\n", readAll());

        network.receive(join(Arrays.copyOfRange(second, 10, second.length), third));
        assertEquals("second\nthird\n", readAll());
    }

    @Test
    void readsRecordReceivedOneByteAtATime() throws Exception {
        handshake(TLS13);

        final StringBuilder result = new StringBuilder();
        for (final byte b : client.record("slow\n")) {
            assertEquals("", result.toString());
            network.receive(new byte[]{b});
            result.append(readAll());
        }

        assertEquals("slow\n", result.toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {TLS12, TLS13})
    void deliversDataBeforeCloseNotify(final String protocol) throws Exception {
        handshake(protocol);
        final String large = repeat('a', 3000);

        network.receive(join(client.record(large), client.record("bye\n"), client.closeNotify()));

        assertEquals(large + "bye\n", readAll());
        assertEquals(-1, lastRead);
        assertFalse(server.isOpen());
    }

    @ParameterizedTest
    @ValueSource(strings = {TLS12, TLS13})
    void deliversDataBeforeEndOfStream(final String protocol) throws Exception {
        handshake(protocol);
        final String large = repeat('a', 3000);

        network.receive(join(client.record(large), client.record("bye\n")));
        network.endOfStream = true;

        assertEquals(large + "bye\n", readAll());
        assertEquals(-1, lastRead);
        assertFalse(server.isOpen());
    }

    @Test
    void closesOnEndOfStreamDuringHandshake() throws Exception {
        handshakeUntilFinished(TLS13);
        network.endOfStream = true;

        assertEquals("", readAll());
        assertEquals(-1, lastRead);
        assertEquals(0, handshakes);
    }

    @Test
    void discardsUnreadDataWhenClosedLocally() throws Exception {
        handshake(TLS13);
        network.receive(client.record(repeat('a', 3000)));
        assertEquals(1024, server.read(ByteBuffer.allocate(1024)));

        server.close();

        assertEquals(-1, server.read(ByteBuffer.allocate(1024)));
    }

    @Test
    void reportsInputBufferedByWrite() throws Exception {
        final byte[] finished = handshakeUntilFinished(TLS13);
        assertFalse(server.hasBufferedInput());
        network.receive(join(finished, client.record("NICK t\r\n")));

        // Writing continues the handshake, which reads from the network.
        server.write(ByteBuffer.wrap("hello\r\n".getBytes(StandardCharsets.UTF_8)));

        assertTrue(server.hasBufferedInput());
        assertEquals("NICK t\r\n", readAll());
        assertFalse(server.hasBufferedInput());
        assertEquals(1, handshakes);
    }

    @ParameterizedTest
    @ValueSource(strings = {TLS12, TLS13})
    void sendsDataWrittenDuringHandshake(final String protocol) throws Exception {
        startHandshake(protocol);
        // More than fits in one record, but not more than write() accepts.
        final String text = repeat('a', 16500) + "\r\n";
        assertEquals(text.length(), server.write(ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8))));

        network.receive(continueHandshake());
        assertEquals("", readAll());
        client.handle(network.takeSent());

        assertEquals(text, client.getReceived());
        assertEquals(1, handshakes);
    }

    /**
     * Handshake until the client is able to send data.
     *
     * @return Handshake data that the client has not sent yet. For TLS 1.3 this
     *         is its Finished. For TLS 1.2 the server finishes last, so it is
     *         empty.
     */
    private byte[] handshakeUntilFinished(final String protocol) throws Exception {
        startHandshake(protocol);
        return continueHandshake();
    }

    private void startHandshake(final String protocol) throws Exception {
        final SSLEngine engine = TlsTestClient.getServerContext().createSSLEngine();
        engine.setUseClientMode(false);
        engine.beginHandshake();
        server = new SSLByteChannel(network, engine);
        server.addHandshakeCompletedListener(hce -> handshakes++);
        client = new TlsTestClient(protocol);
    }

    private byte[] continueHandshake() throws Exception {
        byte[] packet = client.handle(new byte[0]);
        while (!client.isHandshakeDone()) {
            network.receive(packet);
            assertEquals("", readAll());
            packet = client.handle(network.takeSent());
        }
        return packet;
    }

    private void handshake(final String protocol) throws Exception {
        network.receive(handshakeUntilFinished(protocol));
        assertEquals("", readAll());
        client.handle(network.takeSent());
        assertEquals(1, handshakes);
    }

    /** Read in the same way that SocketWrapper does: until read() has nothing to give us. */
    private String readAll() throws Exception {
        final ByteArrayOutputStream result = new ByteArrayOutputStream();
        final ByteBuffer buffer = ByteBuffer.allocate(1024);
        while ((lastRead = server.read(buffer)) > 0) {
            assertEquals(lastRead, buffer.position());
            result.write(buffer.array(), 0, lastRead);
            ((Buffer) buffer).clear();
        }
        return new String(result.toByteArray(), StandardCharsets.UTF_8);
    }

    private static String repeat(final char c, final int count) {
        final char[] chars = new char[count];
        Arrays.fill(chars, c);
        return new String(chars);
    }

    /** Non-blocking channel that reads what the test gives it. */
    private static class MemoryChannel implements ByteChannel {
        private ByteBuffer incoming = ByteBuffer.allocate(0);
        private ByteArrayOutputStream sent = new ByteArrayOutputStream();
        private boolean endOfStream = false;
        private boolean open = true;

        void receive(final byte[] data) {
            final ByteBuffer joined = ByteBuffer.allocate(incoming.remaining() + data.length);
            joined.put(incoming).put(data);
            ((Buffer) joined).flip();
            incoming = joined;
        }

        byte[] takeSent() {
            final byte[] result = sent.toByteArray();
            sent = new ByteArrayOutputStream();
            return result;
        }

        @Override
        public int read(final ByteBuffer dst) throws ClosedChannelException {
            if (!open) { throw new ClosedChannelException(); }
            if (!incoming.hasRemaining() && endOfStream) { return -1; }
            int count = 0;
            while (dst.hasRemaining() && incoming.hasRemaining()) {
                dst.put(incoming.get());
                count++;
            }
            return count;
        }

        @Override
        public int write(final ByteBuffer src) throws ClosedChannelException {
            if (!open) { throw new ClosedChannelException(); }
            final int count = src.remaining();
            while (src.hasRemaining()) {
                sent.write(src.get());
            }
            return count;
        }

        @Override
        public boolean isOpen() {
            return open;
        }

        @Override
        public void close() {
            open = false;
        }
    }
}
